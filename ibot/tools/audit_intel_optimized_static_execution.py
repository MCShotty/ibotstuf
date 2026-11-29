"""Execute synthetic functions after native optimization, relocation and PE writing."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_ARCH_X86, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import UC_X86_REG_EFLAGS, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RIP, UC_X86_REG_RSP

from ibot.reference.alignment import select_block_alignments
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_function_data_emission import LAYOUT_BASE, WRITER
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_inline_late_cfg import emit, encode_inputs
from .audit_intel_inline_profile_layout import InlineProfileLayoutProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_static_image_emission import NT, SECTION_TABLE, StaticEmissionProbe, align, pe_fixture
from .audit_intel_x86_emission import EmissionProbe


CALLEE_OFFSET = 0x80
CALLEE = bytes.fromhex("907501c34889c1c3")
STACK, STOP = 0x6000000, 0x6010000
BASES = (0x140000000, 0x7F0000000000)


def original_program(prefix):
    before_call = b"\x90" * prefix
    after_call = len(before_call) + 5
    caller = before_call + b"\xe8" + struct.pack("<i", CALLEE_OFFSET - after_call) + b"\xc3"
    return caller.ljust(CALLEE_OFFSET, b"\x90") + CALLEE, len(caller)


def execute(code, address, *, zero_flag, accumulator, argument, entry_offset=0, additional_sections=()):
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    for base, data in ((address, code), *additional_sections):
        vm.mem_map(base, align(len(data), 0x1000), UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_write(base, data)
    vm.mem_map(STACK, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    stack_pointer = STACK + 0xFE8
    flags = 2 | (int(zero_flag) << 6)
    vm.mem_write(stack_pointer, struct.pack("<Q", STOP))
    for register, value in ((UC_X86_REG_RSP, stack_pointer), (UC_X86_REG_RAX, accumulator),
                            (UC_X86_REG_RCX, argument), (UC_X86_REG_EFLAGS, flags)):
        vm.reg_write(register, value)
    vm.emu_start(address + entry_offset, STOP, count=256)
    assert vm.reg_read(UC_X86_REG_RIP) == STOP
    assert vm.reg_read(UC_X86_REG_RSP) == stack_pointer + 8 and vm.reg_read(UC_X86_REG_EFLAGS) == flags
    return vm.reg_read(UC_X86_REG_RAX), vm.reg_read(UC_X86_REG_RCX)


def clear_branches(binary, branches, layout):
    expected = tuple((source, target) for source, target, _ in branches)
    assert tuple((source, target) for _, _, _, target, source, _, _ in layout) == expected
    code = bytearray(binary)
    for kind, _, _, _, source, position, addend in layout:
        assert kind in (1, 3)
        width = 1 if kind == 3 else 4
        assert addend == width and 0 <= source < position <= len(binary) - width
        code[position:position + width] = bytes(width)
    return code


def source_image(baseline, number, section_alignment, file_alignment, *, entry_offset=0):
    overlay = b"iBOT synthetic input overlay"
    source, rva, raw = pe_fixture(number, section_alignment, file_alignment, overlay)
    start = raw - file_alignment
    source[start:start + len(baseline)] = baseline
    struct.pack_into("<I", source, NT + 0x28, section_alignment + entry_offset)
    struct.pack_into("<Q", source, NT + 0x30, BASES[0])
    struct.pack_into("<I", source, SECTION_TABLE + 36, 0x60000020)
    return source, rva, raw, overlay


def write_and_read(probe, body, layout, baseline, extents, number, section_alignment, file_alignment, *,
                   entry_offset=0, source_layout=None, original_fixups=()):
    if source_layout is None:
        source_layout = source_image(baseline, number, section_alignment, file_alignment, entry_offset=entry_offset)
    source, rva, raw, overlay = source_layout
    source_rva, = struct.unpack_from("<I", source, SECTION_TABLE + 12)
    extents = tuple((source_rva + start, source_rva + end) for start, end in extents)
    assert probe.size_check(extents, len(body))["accepted"]
    result = probe.write_image(source, body, rva, raw, file_alignment, section_alignment, False, fixups=(layout, original_fixups))
    assert result["status"] == "appended"
    cells, = probe.get(FRAME - 0x10, "Q")
    address, length = probe.get(cells, "QI")
    file_bytes = bytes(probe.machine.mem_read(address, length))
    pe = pefile.PE(data=file_bytes, fast_load=True)
    new = pe.sections[-1]
    assert pe.FILE_HEADER.NumberOfSections == number + 1 and new.Name.rstrip(b"\0") == b".static"
    assert (new.VirtualAddress, new.PointerToRawData, new.Misc_VirtualSize, new.Characteristics) == (rva, raw, len(body), 0x60000020)
    assert bytes(pe.sections[0].get_data()[:len(baseline)]) == baseline
    assert file_bytes[raw + new.SizeOfRawData:][:len(overlay)] == overlay
    return bytes(new.get_data()[:len(body)]), pe.OPTIONAL_HEADER.AddressOfEntryPoint, rva, result["file_sha256"]


def optimized_program(optimizer, encoder, fixups, padding, decoder, profile, count, prefix):
    rows = optimizer.inline_caller(count, prefix, profile)
    order, _ = optimizer.reorder(rows)
    graph, _, requests, _ = optimizer.repair_and_align(rows)
    encoded, blocks, parsed_profiles = encode_inputs(graph, encoder, optimizer.opcodes)
    selections = select_block_alignments(parsed_profiles, 100, 1.0, True)
    assert requests == tuple(record or (1, 0) for record in selections)
    blocks = tuple(block._replace(alignment=boundary, optional_alignment=bool(limit))
                   for block, (boundary, limit) in zip(blocks, requests, strict=True))
    binary, branches, pad = emit(blocks, encoded, fixups, padding, decoder, image_base=LAYOUT_BASE)
    layout = tuple(fixups.data_rows(WRITER + 0xF0))
    body = clear_branches(binary, branches, layout)
    assert body != binary and len(binary) == len(body)
    return binary, body, layout, order, pad


def compare(image):
    optimizer, encoder = InlineProfileLayoutProbe(image), EmissionProbe(image)
    fixups, padding, pe_writer = BranchFixupProbe(image), BlockAlignmentProbe(image), StaticEmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals = Counter()
    witnesses = []
    digest = hashlib.sha256()
    profiles = ((30, 4), (4, 30))
    for profile, count, prefix in product(profiles, (100, 9000), (1, 9, 16)):
        binary, body, layout, order, pad = optimized_program(optimizer, encoder, fixups, padding, decoder, profile, count, prefix)
        baseline, original_size = original_program(prefix)
        for sections, section_alignment, file_alignment in ((1, 0x1000, 0x200), (8, 0x1000, 0x200), (7, 0x2000, 0x400)):
            relocated, original_rva, static_rva, image_hash = write_and_read(
                pe_writer, body, layout, baseline, ((0, original_size),), sections, section_alignment, file_alignment,
            )
            assert relocated == binary
            for zero, base, (acc, arg) in product((False, True), BASES, ((0x102030405060708, 17), (0, 1 << 63))):
                original = execute(baseline, base + original_rva, zero_flag=zero, accumulator=acc, argument=arg)
                actual = execute(relocated, base + static_rva, zero_flag=zero, accumulator=acc, argument=arg)
                assert actual == original == (acc, arg if zero else acc)
                totals["paired_executions"] += 1
            totals.update(images=1, native_relocations=len(layout), code_bytes=len(relocated), padding_bytes=pad)
            digest.update(bytes.fromhex(image_hash))
            if count == 9000 and prefix == 9 and sections == 8:
                witnesses.append(dict(callee_edge_counts=profile, order=order, section_rva=static_rva,
                                      relocations=layout, code=relocated.hex(), file_sha256=image_hash))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, components=["inline-profile-layout.json", "branch-fixup.json", "static-image-emission.json"],
                  fixtures=["synthetic source functions and PE buffers", "native relocation rows with cleared displacement fields",
                            "original and optimized code replayed at two emulated image bases"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
