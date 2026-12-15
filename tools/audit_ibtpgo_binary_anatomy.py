#!/usr/bin/env python3
"""Runnable CLI auditor for ibtpgo64.dll (v1.0.10072.1125) binary anatomy, RTTI, .pdata, and IPC schemas.

Usage:
    PYTHONPATH=src python3 tools/audit_ibtpgo_binary_anatomy.py --help
    PYTHONPATH=src python3 tools/audit_ibtpgo_binary_anatomy.py /path/to/ibtpgo64.dll --out ibtpgo-full-binary-anatomy.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile

from ibotstuf.binary_anatomy import (
    BtGetTraceQuery,
    BtUploadCrashDataQuery,
    BtUploadCrashDataResponse,
    CPUID_GENUINE_INTEL_SPAN,
    DLLMAIN_RVA,
    GENUINE_INTEL_REGS,
    LINK_ORDER_ZONES,
    TEXT_SPLIT_BOUNDARY_RVA,
    VALIDATE_MESSAGE_HEADER_RVA,
    build_gbq0_payload,
    build_gtq0_payload,
    build_ucq0_payload,
    build_ucr0_payload,
    extract_msvc_rtti,
    partition_pdata_entries,
    validate_message_header,
)
from ibotstuf.pdata_unwind_index import build_pdata_symbol_index

CANONICAL_IBTPGO64_SHA256 = "a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1"
CANONICAL_IBTPGO64_SIZE = 36_988_664


def canonical_57_header_vectors() -> list[tuple[int, int, int, int, bool]]:
    """Return the 57 (48 valid, 9 invalid) BtMessageHeader validation vectors for RVA 0x34000."""
    vectors: list[tuple[int, int, int, int, bool]] = []
    for major in (0, 1):
        for minor in (0, 1, 255):
            for msg_type in range(1, 9):
                vectors.append((major, minor, msg_type, 16 + msg_type * 4, True))
    vectors.extend([
        (2, 0, 1, 16, False),
        (255, 0, 1, 64, False),
        (1, 0, 0, 16, False),
        (1, 0, 9, 16, False),
        (1, 0, 0xFFFF, 32, False),
        (1, 0, 1, 0, False),
        (1, 0, 1, 1, False),
        (1, 0, 8, 15, False),
        (2, 1, 0, 8, False),
    ])
    return vectors


def _try_unicorn_verify_header_validator(
    mapped: bytes,
    image_base: int,
    vectors: list[tuple[int, int, int, int, bool]],
) -> dict[str, object]:
    """Execute RVA 0x34000 (validate_message_header) in Unicorn when unicorn-engine is installed."""
    try:
        import unicorn  # type: ignore[import-not-found]
        from unicorn import x86_const  # type: ignore[import-not-found]
    except ImportError:
        return {"unicorn_available": False, "executed_vectors": 0}

    mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    code_page = (image_base + VALIDATE_MESSAGE_HEADER_RVA) & ~0xFFF
    mu.mem_map(code_page, 0x4000)
    page_off = code_page - image_base
    mu.mem_write(code_page, bytes(mapped[page_off : page_off + 0x4000]))

    stack_base = 0x7FFF0000
    ret_sentinel = 0x7FFF3FF0
    mu.mem_map(stack_base, 0x4000)
    mu.mem_write(ret_sentinel, b"\xc3")

    for major, minor, mtype, tsize, expected in vectors:
        rsp = stack_base + 0x2000
        mu.mem_write(rsp, struct.pack("<Q", ret_sentinel))
        mu.reg_write(x86_const.UC_X86_REG_RSP, rsp)
        mu.reg_write(x86_const.UC_X86_REG_RCX, major)
        mu.reg_write(x86_const.UC_X86_REG_RDX, minor)
        mu.reg_write(x86_const.UC_X86_REG_R8, mtype)
        mu.reg_write(x86_const.UC_X86_REG_R9, tsize)
        mu.emu_start(image_base + VALIDATE_MESSAGE_HEADER_RVA, ret_sentinel)
        al = mu.reg_read(x86_const.UC_X86_REG_RAX) & 0xFF
        if bool(al) != expected:
            raise AssertionError(f"Unicorn 0x34000 mismatch on {(major, minor, mtype, tsize)}: {al} != {expected}")

    return {"unicorn_available": True, "executed_vectors": len(vectors), "all_matched": True}


def audit_pe_binary_anatomy(
    raw_pe: bytes,
    *,
    verify_canonical_ibtpgo: bool = True,
    run_unicorn: bool = True,
) -> dict[str, object]:
    """Audit PE sections, exports, imports, 13-zone .pdata, MSVC RTTI, landmarks, and UNWIND_INFO index."""
    file_sha256 = hashlib.sha256(raw_pe).hexdigest()
    if verify_canonical_ibtpgo:
        if len(raw_pe) != CANONICAL_IBTPGO64_SIZE or file_sha256 != CANONICAL_IBTPGO64_SHA256:
            raise ValueError(
                f"Expected ibtpgo64.dll v1.0.10072.1125 ({CANONICAL_IBTPGO64_SIZE} B, "
                f"SHA-256 {CANONICAL_IBTPGO64_SHA256}), got {len(raw_pe)} B / {file_sha256}"
            )

    pe = pefile.PE(data=raw_pe, fast_load=True)
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
        ]
    )
    image_base = int(pe.OPTIONAL_HEADER.ImageBase)
    mapped = pe.get_memory_mapped_image(max_virtual_address=pe.OPTIONAL_HEADER.SizeOfImage)

    sections_info = []
    sec_by_name: dict[str, pefile.SectionStructure] = {}
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin1")
        sec_by_name[name] = s
        sections_info.append({
            "name": name,
            "virtual_address": int(s.VirtualAddress),
            "virtual_size": int(s.Misc_VirtualSize),
            "raw_size": int(s.SizeOfRawData),
        })

    exports_info = []
    exports_by_rva: dict[int, str] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            sym_name = sym.name.decode("ascii", errors="replace") if sym.name else f"ord_{sym.ordinal}"
            rva = int(sym.address)
            exports_by_rva[rva] = sym_name
            exports_info.append({"ordinal": int(sym.ordinal), "rva": rva, "name": sym_name})

    imports_by_dll: dict[str, int] = {}
    total_imports = 0
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode("ascii", errors="replace")
            count = len(entry.imports)
            imports_by_dll[dll_name] = imports_by_dll.get(dll_name, 0) + count
            total_imports += count

    text_sec = sec_by_name[".text"]
    rdata_sec = sec_by_name[".rdata"]
    data_sec = sec_by_name.get(".data")
    pdata_sec = sec_by_name[".pdata"]

    text_range = (int(text_sec.VirtualAddress), int(text_sec.VirtualAddress + text_sec.Misc_VirtualSize))
    rdata_range = (int(rdata_sec.VirtualAddress), int(rdata_sec.VirtualAddress + rdata_sec.Misc_VirtualSize))
    data_range = (
        (int(data_sec.VirtualAddress), int(data_sec.VirtualAddress + max(data_sec.Misc_VirtualSize, data_sec.SizeOfRawData)))
        if data_sec is not None
        else None
    )
    pdata_range = (int(pdata_sec.VirtualAddress), int(pdata_sec.VirtualAddress + pdata_sec.Misc_VirtualSize))

    raw_pdata_rows = []
    for pos in range(pdata_range[0], pdata_range[1], 12):
        b_rva, e_rva, u_rva = struct.unpack_from("<3I", mapped, pos)
        byte0 = mapped[u_rva & ~1]
        raw_pdata_rows.append((b_rva, e_rva, u_rva, byte0))

    zones = LINK_ORDER_ZONES if verify_canonical_ibtpgo else (
        LINK_ORDER_ZONES if text_range[1] <= LINK_ORDER_ZONES[-1].end_rva else ()
    )
    pdata_anatomy = partition_pdata_entries(raw_pdata_rows, zones=zones or LINK_ORDER_ZONES)

    rtti = extract_msvc_rtti(
        mapped,
        image_base,
        rdata_range=rdata_range,
        text_range=text_range,
        data_range=data_range,
    )
    td_digest = hashlib.sha256(
        "\n".join(f"{td.rva:#x}:{td.mangled_name}" for td in rtti.type_descriptors).encode("utf-8")
    ).hexdigest()
    vt_digest = hashlib.sha256(
        "\n".join(
            f"{vt.vtable_rva:#x}:{vt.mangled_name}:{','.join(hex(m) for m in vt.methods)}"
            for vt in rtti.vtables
        ).encode("utf-8")
    ).hexdigest()

    pdata_records, pdata_symbol_sha256 = build_pdata_symbol_index(
        mapped,
        image_base,
        pdata_range=pdata_range,
        text_range=text_range,
        rdata_range=rdata_range,
        data_range=data_range,
        exports_by_rva=exports_by_rva,
        zones=zones or LINK_ORDER_ZONES,
    )

    dllmain_bytes = bytes(mapped[DLLMAIN_RVA : DLLMAIN_RVA + 6]) if DLLMAIN_RVA + 6 <= len(mapped) else b""
    cpuid_lo, cpuid_hi = CPUID_GENUINE_INTEL_SPAN
    cpuid_window = bytes(mapped[cpuid_lo:cpuid_hi]) if cpuid_hi <= len(mapped) else b""
    cpuid_immediates_present = all(struct.pack("<I", reg) in cpuid_window for reg in GENUINE_INTEL_REGS)

    vectors = canonical_57_header_vectors()
    clean_room_ok = all(validate_message_header(maj, minr, mt, ts) == exp for maj, minr, mt, ts, exp in vectors)
    unicorn_status = (
        _try_unicorn_verify_header_validator(mapped, image_base, vectors)
        if (run_unicorn and verify_canonical_ibtpgo)
        else {"unicorn_available": False, "executed_vectors": 0}
    )

    if verify_canonical_ibtpgo:
        assert len(sections_info) == 14
        assert len(exports_info) == 5
        assert total_imports == 270
        assert pdata_anatomy.total_entries == 91_464
        assert pdata_anatomy.root_functions == 62_781
        assert pdata_anatomy.chained_fragments == 28_683
        assert pdata_anatomy.unsplit_prefix_chained == 0
        assert len(rtti.type_descriptors) == 592
        assert len(rtti.complete_object_locators) == 207
        assert len(rtti.vtables) == 207
        assert rtti.total_virtual_slots == 791

    return {
        "dll_size_bytes": len(raw_pe),
        "dll_sha256": file_sha256,
        "image_base": image_base,
        "text_split_boundary_rva": TEXT_SPLIT_BOUNDARY_RVA,
        "section_count": len(sections_info),
        "sections": sections_info,
        "export_count": len(exports_info),
        "exports": exports_info,
        "import_count": total_imports,
        "imports_by_dll": imports_by_dll,
        "pdata": {
            "total_entries": pdata_anatomy.total_entries,
            "root_functions": pdata_anatomy.root_functions,
            "chained_fragments": pdata_anatomy.chained_fragments,
            "unsplit_prefix_roots": pdata_anatomy.unsplit_prefix_roots,
            "unsplit_prefix_chained": pdata_anatomy.unsplit_prefix_chained,
            "split_suffix_roots": pdata_anatomy.split_suffix_roots,
            "split_suffix_chained": pdata_anatomy.split_suffix_chained,
            "symbol_index_records": len(pdata_records),
            "symbol_index_sha256": pdata_symbol_sha256,
            "zones": [z._asdict() for z in pdata_anatomy.zones],
        },
        "rtti": {
            "type_descriptor_count": len(rtti.type_descriptors),
            "complete_object_locator_count": len(rtti.complete_object_locators),
            "vtable_count": len(rtti.vtables),
            "total_virtual_slots": rtti.total_virtual_slots,
            "type_descriptors_sha256": td_digest,
            "vtables_sha256": vt_digest,
        },
        "landmarks": {
            "dllmain_rva": DLLMAIN_RVA,
            "dllmain_mov_eax_1_ret": dllmain_bytes == b"\xb8\x01\x00\x00\x00\xc3",
            "cpuid_genuine_intel_span": list(CPUID_GENUINE_INTEL_SPAN),
            "cpuid_immediates_present": cpuid_immediates_present,
            "validate_message_header_rva": VALIDATE_MESSAGE_HEADER_RVA,
            "header_vectors_total": len(vectors),
            "header_vectors_accepted": sum(1 for *_, exp in vectors if exp),
            "header_vectors_rejected": sum(1 for *_, exp in vectors if not exp),
            "clean_room_header_vectors_verified": clean_room_ok,
            "unicorn_header_verification": unicorn_status,
        },
        "canonical_flatbuffers_digests": {
            "GTQ0_empty_sha256": hashlib.sha256(build_gtq0_payload(BtGetTraceQuery())).hexdigest(),
            "UCQ0_sample_sha256": hashlib.sha256(
                build_ucq0_payload(BtUploadCrashDataQuery("app.exe", b"crash"))
            ).hexdigest(),
            "UCR0_default3_sha256": hashlib.sha256(
                build_ucr0_payload(BtUploadCrashDataResponse(status=3))
            ).hexdigest(),
            "GBQ0_sample_sha256": hashlib.sha256(build_gbq0_payload({"app.exe": "1.0"})).hexdigest(),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path, help="Path to ibtpgo64.dll (v1.0.10072.1125)")
    parser.add_argument("--out", type=Path, help="Optional JSON receipt output path")
    parser.add_argument(
        "--allow-noncanonical",
        action="store_true",
        help="Audit any x64 PE without enforcing canonical v1.0.10072.1125 SHA-256 assertions",
    )
    parser.add_argument("--no-unicorn", action="store_true", help="Skip optional Unicorn execution of 0x34000")
    args = parser.parse_args()

    report = audit_pe_binary_anatomy(
        args.dll.read_bytes(),
        verify_canonical_ibtpgo=not args.allow_noncanonical,
        run_unicorn=not args.no_unicorn,
    )
    rendered = json.dumps(report, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    print(rendered, end="")


if __name__ == "__main__":
    main()
