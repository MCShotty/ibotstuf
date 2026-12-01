"""Trace source PE unwind entries through the original conditional-move pass and plain metadata writer."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_direct_call_profiles import CALLEE, CALLER, sources
from .audit_intel_icp_jump_validation import TABLE
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pe_function_discovery import FunctionDiscoveryProbe, exception_image
from .audit_intel_profiled_region_conversion import ProfiledConversionProbe
from .audit_intel_profiled_region_image import SECTION_ALIGNMENT, check_execution, emit_image, finish_driver, place_functions
from .audit_intel_secondary_entry_layout import STACK, STOP
from .audit_intel_static_exception_directory import StaticExceptionDirectoryProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import OPCODE_COUNT
from .profiled_plain_unwind import PlainUnwindWriter, RANGES


def source_with_metadata(bodies, covered):
    # Both sources keep RSP fixed at their instruction boundaries. The caller starts with a three-byte register move.
    code = (b"\x90" * (CALLEE - TABLE) + bodies[CALLEE]).ljust(CALLER - TABLE, b"\x90") + bodies[CALLER]
    xdata = 2 * SECTION_ALIGNMENT + 0x100
    headers = {CALLEE: bytes.fromhex("01000000"), CALLER: bytes.fromhex("01030000")}
    rows = [(fn - BASES[0], fn - BASES[0] + len(bodies[fn]), xdata + 4 * int(fn == CALLER)) for fn in covered]
    layout = exception_image(code, rows, unwind_records=[(xdata + 4, headers[CALLER])],
                             text_rva=SECTION_ALIGNMENT, entry_offset=CALLER - TABLE)
    return layout, rows, {fn: headers[fn] for fn in covered}


def stack_depths(pe, entry, extent, cs):
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    base = pe.OPTIONAL_HEADER.ImageBase
    for section in pe.sections:
        if section.Characteristics & 0x20000000:
            vm.mem_map(base + section.VirtualAddress, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            vm.mem_write(base + section.VirtualAddress, section.get_data())
    vm.mem_map(STACK - 0x1000, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
    observed = {}

    def record(vm, address, size, data):
        offset = address - base - entry
        depth = STACK - vm.reg_read(x86.UC_X86_REG_RSP)
        assert observed.setdefault(offset, depth) == depth

    vm.hook_add(UC_HOOK_CODE, record, begin=base + entry, end=base + entry + extent - 1)
    for zero in (0, 1):
        vm.mem_write(STACK, struct.pack("<Q", STOP))
        vm.reg_write(x86.UC_X86_REG_RSP, STACK)
        vm.reg_write(x86.UC_X86_REG_EFLAGS, 0x202 | zero << 6)
        vm.emu_start(base + entry, STOP, count=32)
        assert vm.reg_read(x86.UC_X86_REG_RIP) == STOP and vm.reg_read(x86.UC_X86_REG_RSP) == STACK + 8
    decoded = tuple(cs.disasm(pe.get_data(entry, extent), 0))
    assert sum(i.size for i in decoded) == extent and set(observed) == {i.address for i in decoded}
    return sorted(observed.items())


def compare(image):
    discovery, encoder = FunctionDiscoveryProbe(image), EmissionProbe(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    call_opcode = next(i for i in range(OPCODE_COUNT) if encoder.opcode_name(i) == "CALL64pcrel32")
    module, directory = ModuleRelocationWriter(image, call_opcode), StaticExceptionDirectoryProbe(image)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for cc, (shape, control), covered in product((4, 5), (("triangle", "default"), ("triangle", "dry_run"), ("diamond", "default")),
                                                  ((CALLEE,), (CALLER,), (CALLEE, CALLER))):
        body = bytes((0x70 + cc, 4)) + bytes.fromhex("4889d090c3" if shape == "triangle" else "4889c8c34889d0c3")
        bodies, _ = sources(1, 0, body)
        layout, rows, headers = source_with_metadata(bodies, covered)
        original = pefile.PE(data=bytes(layout[0]))
        for base in BASES:
            assert discovery.discover(layout[0], base, True) == (tuple(row[:2] for row in rows), 12 * len(rows))
        probe = ProfiledConversionProbe(image)
        source, _, _, _ = probe.profile(discovery, registers, cs, 1, 0, "missing", 200_000, False, caller_entries=100_000,
                                        registered=(), taken_profile=(200_000, 20_001), callee_body=body)
        assert source == bodies and all(original.get_data(fn - BASES[0], len(raw)) == raw for fn, raw in source.items())
        unwind = PlainUnwindWriter(probe, original, layout[1])
        assert unwind.unwind_bytes == headers and unwind.source_rows == rows
        unwind.bind()
        probe.inline(False)
        assert probe.clone_count == 1 and probe.regions(probe.functions[CALLER], 10, 2)["regions"] == 1
        converted = probe.run_conversion(shape, cc, control)
        finish_driver(probe, converted)
        translated, _ = place_functions(probe, module, encoder, shape)
        final, code, image_hash, metadata = emit_image(probe, directory, translated, source, cs, source_layout=layout, unwind=unwind)
        section_names = [s.Name.rstrip(b"\0").decode() for s in final.sections]
        assert section_names == [".s0", ".pdata0", ".static", ".pdata"]
        old_headers = original.OPTIONAL_HEADER.SizeOfHeaders
        new_headers = final.OPTIONAL_HEADER.SizeOfHeaders
        assert new_headers > old_headers
        for fn, old, new in zip(covered, rows, metadata.translated_rows, strict=True):
            header = headers[fn]
            assert final.get_data(old[2], len(header)) == final.get_data(new[2], len(header)) == header
            assert new[2] % 4 == 0 and new[0] == layout[1] + translated.positions[fn, 0]
        start = layout[1] + translated.positions[CALLER, 0]
        width = len(code) - translated.positions[CALLER, 0]
        installed = converted["installed"]
        source_depths = stack_depths(final, CALLER - BASES[0], len(source[CALLER]), cs)
        assert all(depth == 0 for _, depth in source_depths)
        depths = stack_depths(final, start, width, cs)
        active = [offset for offset, depth in depths if depth]
        assert active == ([8, 12, 17, 22, 27, 32, 36, 37, 42, 46] if installed else [])
        assert all(depth in (0, 24) for _, depth in depths)
        caller_row = next((row for row in metadata.translated_rows if row[0] == start), None)
        if caller_row:
            assert caller_row[1] == start + width and final.get_data(caller_row[2], 4) == b"\x01\x03\x00\x00"
        assert bool(caller_row) == (CALLER in covered)
        comparisons, changed = check_execution(final, translated.positions, cc, shape, installed)
        totals.update(images=1, original_tables_scanned=2, source_rows=len(rows), translated_rows=len(metadata.translated_rows),
                      metadata_alignment_bytes=metadata.padding, pe_header_growths=1, converted_callers=installed,
                      converted_callers_with_source_rows=installed and bool(caller_row),
                      observed_instruction_offsets_below_entry_rsp=len(active),
                      offsets_below_entry_rsp_with_zero_unwind_codes=len(active) if caller_row else 0,
                      execution_pairs=comparisons, differing_return_status_flags=changed)
        record = dict(condition=cc, shape=shape, control=control, covered_functions=covered, source_rows=rows,
                      translated_rows=metadata.translated_rows, static_reference_offsets=metadata.references, bounds=metadata.bounds,
                      alignment_padding=metadata.padding, pe_header_sizes=(old_headers, new_headers), pe_sections=section_names,
                      installed=installed, caller_unwind_header=headers[CALLER].hex() if caller_row else None,
                      caller_code_size=width, source_rsp_depths=source_depths, translated_rsp_depths=depths,
                      file_sha256=image_hash, execution_pairs=comparisons)
        digest.update(json.dumps(record, sort_keys=True).encode("ascii"))
        if cc == 5 and (covered == (CALLEE, CALLER) or installed):
            witnesses.append(record)
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    code, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    for site, operand in ((0x15A212, "rsi, 0xfffffffffffffffc"), (0x15A6ED, "rax"), (0x11EFF1, "0x11edc0"),
                          (0x11F011, "0x203ad0"), (0x15A722, "0xd9c30"), (0x15A75A, "0xd9c30")):
        assert code[site].op_str == operand, hex(site)
    result = dict(sha256=REFERENCE_SHA256, ranges=ranges,
                  components=["profiled-region-image.json", "pe-function-discovery.json", "basic-unwind-metadata.json",
                              "exception-writer-registry.json", "static-image-header-growth.json"],
                  fixtures=["private PE with separate code and pdata sections and version-one source unwind headers",
                            "native source table discovery and supplied plain-kind records keyed by their actual PE start addresses",
                            "original binding, transformation and complete registry-to-append path on the same function objects",
                            "source and translated instruction-boundary RSP observations in x64 emulation"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
