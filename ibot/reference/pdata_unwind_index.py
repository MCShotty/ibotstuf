"""Clean-room AMD64 .pdata UNWIND_INFO symbol-index builder and production switch-table handoff model."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
import hashlib
import json
from pathlib import Path
import struct
from typing import NamedTuple

from .binary_anatomy import LINK_ORDER_ZONES, TextZone, extract_msvc_rtti, zone_for_rva
from .translation_metadata import apply_runtime_relocations


# AMD64 UNWIND_OP_CODES (Windows x64 ABI, versions 1 and 2)
UWOP_PUSH_NONVOL = 0
UWOP_ALLOC_LARGE = 1
UWOP_ALLOC_SMALL = 2
UWOP_SET_FPREG = 3
UWOP_SAVE_NONVOL = 4
UWOP_SAVE_NONVOL_FAR = 5
UWOP_EPILOG = 6          # Version 2 epilog descriptor (1 or 2 slots depending on first)
UWOP_SPARE_CODE = 7
UWOP_SAVE_XMM128 = 8
UWOP_SAVE_XMM128_FAR = 9
UWOP_PUSH_MACHFRAME = 10

UNW_FLAG_EHANDLER = 0x1
UNW_FLAG_UHANDLER = 0x2
UNW_FLAG_CHAININFO = 0x4

# Production relocation handoff landmarks in ibtpgo64.dll (v1.0.10072.1125)
CONSTRUCT_METADATA_CALL_RVA = 0x00A3E91   # call 0xd98d0 (TranslationImageMetadata ctor)
METADATA_CTOR_RVA = 0x00D98D0             # initializes meta + 0x58 = 0
WHOLE_MODULE_WRITER_RVA = 0x014F410       # emits kind=0 layout rows into meta + 0xf0 for surviving absolute tables
APPLY_RUNTIME_RELOCATIONS_RVA = 0x00E1BA0 # accepts layout kinds {1, 3, 4, 5, 6}; returns 0 on kind=0
RUNTIME_DRIVER_CHECK_RVA = 0x00C3947      # call 0xe1ba0 -> je 0xc3ed9 (xor ebx, ebx; skips 0xc3966 thunk install)
STATIC_DRIVER_CHECK_RVA = 0x00C370A       # call 0xe1ba0 -> skips 0xd87a0 payload copy on 0 (fixups_rejected)

ACCEPTED_LAYOUT_RELOCATION_KINDS = frozenset({1, 3, 4, 5, 6})


class UnwindFrameSummary(NamedTuple):
    version: int
    flags: int
    prolog_size: int
    code_count: int
    frame_register: int
    frame_offset_bytes: int
    fixed_stack_alloc_bytes: int
    pushed_gpr_count: int
    saved_gpr_count: int
    saved_xmm_count: int
    has_machine_frame: bool
    chained_parent_begin_rva: int | None


class PdataSymbolRecord(NamedTuple):
    index: int
    begin_rva: int
    end_rva: int
    unwind_rva: int
    span_bytes: int
    zone_index: int
    zone_name: str
    is_chained: bool
    unwind: UnwindFrameSummary
    export_name: str
    rtti_class: str
    rtti_slot: int


def parse_amd64_unwind_info(mapped: bytes | bytearray | memoryview, unwind_rva: int) -> UnwindFrameSummary:
    """Decode an AMD64 Windows UNWIND_INFO structure (versions 1 and 2) into frame metrics."""
    if unwind_rva & 1:
        parent_rva = unwind_rva & ~1
        p_begin, _, _ = struct.unpack_from("<3I", mapped, parent_rva)
        return UnwindFrameSummary(1, UNW_FLAG_CHAININFO, 0, 0, 0, 0, 0, 0, 0, 0, False, p_begin)

    hdr, prolog, count, frame_and_off = struct.unpack_from("<4B", mapped, unwind_rva)
    version = hdr & 0x7
    if version not in (1, 2):
        raise ValueError(f"Unsupported AMD64 UNWIND_INFO version {version} at {unwind_rva:#x}")
    flags = (hdr >> 3) & 0x1F
    frame_reg = frame_and_off & 0xF
    frame_off = ((frame_and_off >> 4) & 0xF) * 16

    alloc_bytes = 0
    pushed_gprs = 0
    saved_gprs = 0
    saved_xmms = 0
    mach_frame = False

    slot = 0
    codes_base = unwind_rva + 4
    while slot < count:
        _code_off, op_and_info = struct.unpack_from("<2B", mapped, codes_base + 2 * slot)
        op = op_and_info & 0xF
        info = (op_and_info >> 4) & 0xF
        if op == UWOP_PUSH_NONVOL:
            pushed_gprs += 1
            slot += 1
        elif op == UWOP_ALLOC_LARGE:
            if info == 0:
                units, = struct.unpack_from("<H", mapped, codes_base + 2 * (slot + 1))
                alloc_bytes += units * 8
                slot += 2
            elif info == 1:
                raw_bytes, = struct.unpack_from("<I", mapped, codes_base + 2 * (slot + 1))
                alloc_bytes += raw_bytes
                slot += 3
            else:
                raise ValueError(f"Invalid UWOP_ALLOC_LARGE info={info} at {unwind_rva:#x}")
        elif op == UWOP_ALLOC_SMALL:
            alloc_bytes += info * 8 + 8
            slot += 1
        elif op == UWOP_SET_FPREG:
            slot += 1
        elif op == UWOP_SAVE_NONVOL:
            saved_gprs += 1
            slot += 2
        elif op == UWOP_SAVE_NONVOL_FAR:
            saved_gprs += 1
            slot += 3
        elif op in (UWOP_EPILOG, UWOP_SPARE_CODE):
            slot += 1
        elif op == UWOP_SAVE_XMM128:
            saved_xmms += 1
            slot += 2
        elif op == UWOP_SAVE_XMM128_FAR:
            saved_xmms += 1
            slot += 3
        elif op == UWOP_PUSH_MACHFRAME:
            mach_frame = True
            alloc_bytes += 48 if info == 1 else 40
            slot += 1
        else:
            raise ValueError(f"Unknown AMD64 UNWIND_OP_CODE {op} at {unwind_rva:#x}")

    chained_parent: int | None = None
    if flags & UNW_FLAG_CHAININFO:
        aligned_slots = (count + 1) & ~1
        chained_parent, _, _ = struct.unpack_from("<3I", mapped, codes_base + 2 * aligned_slots)

    return UnwindFrameSummary(
        version=version,
        flags=flags,
        prolog_size=prolog,
        code_count=count,
        frame_register=frame_reg,
        frame_offset_bytes=frame_off,
        fixed_stack_alloc_bytes=alloc_bytes,
        pushed_gpr_count=pushed_gprs,
        saved_gpr_count=saved_gprs,
        saved_xmm_count=saved_xmms,
        has_machine_frame=mach_frame,
        chained_parent_begin_rva=chained_parent,
    )


def build_pdata_symbol_index(
    mapped: bytes | bytearray | memoryview,
    image_base: int,
    *,
    pdata_range: tuple[int, int],
    text_range: tuple[int, int],
    rdata_range: tuple[int, int],
    data_range: tuple[int, int] | None = None,
    exports_by_rva: dict[int, str] | None = None,
    zones: Sequence[TextZone] = LINK_ORDER_ZONES,
) -> tuple[tuple[PdataSymbolRecord, ...], str]:
    """Build all 91,464 canonical .pdata symbol records and compute their deterministic SHA-256 digest."""
    rtti = extract_msvc_rtti(
        mapped,
        image_base,
        rdata_range=rdata_range,
        text_range=text_range,
        data_range=data_range,
    )
    vtable_binding: dict[int, tuple[str, int]] = {}
    for vt in rtti.vtables:
        for slot_idx, fn_rva in enumerate(vt.methods):
            vtable_binding.setdefault(fn_rva, (vt.mangled_name, slot_idx))

    export_map = exports_by_rva or {}
    zone_list = tuple(zones)
    zone_idx_by_name = {z.name: i for i, z in enumerate(zone_list)}

    pdata_lo, pdata_hi = pdata_range
    records: list[PdataSymbolRecord] = []
    hasher = hashlib.sha256()

    for idx, pos in enumerate(range(pdata_lo, pdata_hi, 12)):
        begin_rva, end_rva, unwind_rva = struct.unpack_from("<3I", mapped, pos)
        zone = zone_for_rva(begin_rva, zone_list)
        z_idx = zone_idx_by_name[zone.name]
        unwind = parse_amd64_unwind_info(mapped, unwind_rva)
        is_chained = bool(unwind.flags & UNW_FLAG_CHAININFO)
        exp_name = export_map.get(begin_rva, "")
        rtti_cls, rtti_slot = vtable_binding.get(begin_rva, ("", -1))

        rec = PdataSymbolRecord(
            index=idx,
            begin_rva=begin_rva,
            end_rva=end_rva,
            unwind_rva=unwind_rva,
            span_bytes=end_rva - begin_rva,
            zone_index=z_idx,
            zone_name=zone.name,
            is_chained=is_chained,
            unwind=unwind,
            export_name=exp_name,
            rtti_class=rtti_cls,
            rtti_slot=rtti_slot,
        )
        records.append(rec)
        canonical_row = (
            f"{idx}:{begin_rva:#x}:{end_rva:#x}:{unwind_rva:#x}:{z_idx}:{int(is_chained)}:"
            f"v{unwind.version}:f{unwind.flags}:p{unwind.prolog_size}:c{unwind.code_count}:"
            f"fr{unwind.frame_register}+{unwind.frame_offset_bytes}:sa{unwind.fixed_stack_alloc_bytes}:"
            f"pg{unwind.pushed_gpr_count}:sg{unwind.saved_gpr_count}:sx{unwind.saved_xmm_count}:"
            f"mf{int(unwind.has_machine_frame)}:cp{unwind.chained_parent_begin_rva or 0:#x}:"
            f"{exp_name}:{rtti_cls}@{rtti_slot}\n"
        )
        hasher.update(canonical_row.encode("utf-8"))

    return tuple(records), hasher.hexdigest()


class ProductionTableHandoffOutcome(NamedTuple):
    metadata_flag_0x58: int
    has_kind0_layout_rows: bool
    relocator_accepted: bool
    runtime_reaches_thunk_install: bool
    static_status: str


def simulate_production_table_handoff(
    image: bytearray,
    layout_rows: Iterable[tuple[int, ...]],
    trampoline_rows: Iterable[tuple[int, ...]],
    original_base: int,
    translated_base: int,
    *,
    metadata_flag_0x58: int = 0,
) -> ProductionTableHandoffOutcome:
    """Model the production 0xd98d0 -> 0x14f410 -> 0xe1ba0 -> 0xc3936 / 0xc36ef switch-table handoff.

    In production runs, TranslationImageMetadata::TranslationImageMetadata (0xd98d0, called at 0xa3e91)
    initializes meta + 0x58 to 0 and no default pass modifies it. Surviving 8-byte absolute jump tables
    emit kind == 0 rows into meta + 0xf0 (layout_rows), causing 0xe1ba0 (apply_runtime_relocations)
    to return False (0) and both live (0xc394e -> 0xc3ed9) and StaticBT (0xc370a) drivers to reject
    the module, whereas 32-bit relative/PIC switch tables emit kind == 6 rows and succeed.
    """
    if metadata_flag_0x58 != 0:
        raise ValueError("Production TranslationImageMetadata (0xd98d0) always leaves meta + 0x58 == 0")
    layout_tuple = tuple(layout_rows)
    tramp_tuple = tuple(trampoline_rows)
    has_kind0 = any(row[0] == 0 for row in layout_tuple)

    runtime_buf = bytearray(image)
    accepted = apply_runtime_relocations(
        runtime_buf, layout_tuple, tramp_tuple, original_base, translated_base, static=False
    )
    return ProductionTableHandoffOutcome(
        metadata_flag_0x58=metadata_flag_0x58,
        has_kind0_layout_rows=has_kind0,
        relocator_accepted=accepted,
        runtime_reaches_thunk_install=accepted,
        static_status="appended" if accepted else "fixups_rejected",
    )


def main() -> None:
    import argparse
    import pefile

    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path, help="Path to ibtpgo64.dll (v1.0.10072.1125)")
    cli.add_argument("--out", type=Path, help="Optional JSON output receipt path")
    args = cli.parse_args()

    raw = args.dll.read_bytes()
    pe = pefile.PE(data=raw, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    mapped = pe.get_memory_mapped_image(max_virtual_address=pe.OPTIONAL_HEADER.SizeOfImage)
    sec = {s.Name.rstrip(b"\0").decode("latin1"): s for s in pe.sections}
    exports = {
        sym.address: (sym.name.decode("ascii") if sym.name else f"ord_{sym.ordinal}")
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols
    }

    records, symbol_sha256 = build_pdata_symbol_index(
        mapped,
        pe.OPTIONAL_HEADER.ImageBase,
        pdata_range=(sec[".pdata"].VirtualAddress, sec[".pdata"].VirtualAddress + sec[".pdata"].Misc_VirtualSize),
        text_range=(sec[".text"].VirtualAddress, sec[".text"].VirtualAddress + sec[".text"].Misc_VirtualSize),
        rdata_range=(sec[".rdata"].VirtualAddress, sec[".rdata"].VirtualAddress + sec[".rdata"].Misc_VirtualSize),
        data_range=(sec[".data"].VirtualAddress, sec[".data"].VirtualAddress + sec[".data"].SizeOfRawData),
        exports_by_rva=exports,
    )
    summary = {
        "total_pdata_records": len(records),
        "root_functions": sum(not r.is_chained for r in records),
        "chained_fragments": sum(r.is_chained for r in records),
        "unwind_v1_records": sum(r.unwind.version == 1 for r in records),
        "unwind_v2_records": sum(r.unwind.version == 2 for r in records),
        "exported_pdata_functions": sum(bool(r.export_name) for r in records),
        "rtti_vtable_bound_functions": sum(r.rtti_slot >= 0 for r in records),
        "symbol_index_sha256": symbol_sha256,
    }
    if args.out:
        args.out.write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
