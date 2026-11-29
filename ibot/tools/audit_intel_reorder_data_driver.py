"""Replay Intel's data-ordering driver through writing and native cleanup."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP,
)

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_reorder_data_handoff import NAMES, SIZES, ReorderDataHandoffProbe, expected
from .audit_intel_reorder_data_placement import ALLOW_NAMES, MAX_BYTES, MAX_SYMBOLS, SKIP_NAMES, UINT32_MAX, WRITE_SECTION
from .audit_intel_reorder_data_writer import SOURCE_BYTES
from .audit_intel_reorder_data_zero_relocation import ARCHITECTURE, ReorderDataZeroProbe
from .audit_intel_x86_shortening import RETURN, map_ranges


DOUBLE_FORMAT, FORMAT_VTABLE = 0x2907F0, 0x1753DB8
RANGES = {
    "complete_placement_statistics_and_release_vector": (WRITE_SECTION, 0x38B77C),
    "finish_section_split_and_release_driver_state": (0x38CDDC, 0x38D256),
    "commit_stationary_data_section": (0x7D19A0, 0x7D19B3),
    "append_format_to_log": (0x2C06A0, 0x2C07F6),
}
STRINGS = ((0x1FA9868, 0x1FA9881), (0x1FA9FD0, 0x1FA9FEA), (0x1FAA528, 0x1FAA533),
           (0x1F9F400, 0x1F9F40B), (0x1EE2B6C, 0x1EE2B6D), (0x1753F88, 0x1753F90))
ALIGNMENTS = {"first": 1, "second": 8, "third": 16}
POSITIONS = {name: 0x100 * index for index, name in enumerate(NAMES)}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x38B5F5], 1) == FORMAT_VTABLE
    assert image.get_string_at_rva(rip_target(instructions[0x38B5EA], 1)) == b" (%.1f%%)"
    for site, mnemonic, operands in (
        (0x38D064, "call", "0x7d1980"), (0x38D074, "call", "0x7d19a0"),
        (0x38B6AC, "call", "0x2c0150"), (0x38D1F0, "call", "0x3ba304"),
        (0x38D218, "mov", "qword ptr [rbx], 0"),
    ):
        entry = instructions[site]
        assert (entry.mnemonic, entry.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["COFF context with section bytes and optional relocations",
                                         "seeded access counts and typed function profile records",
                                         "runtime allocation, byte movement and floating-point diagnostic formatting"])


class ReorderDataDriverProbe(ReorderDataHandoffProbe, ReorderDataZeroProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (DOUBLE_FORMAT, DOUBLE_FORMAT + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (*STRINGS, (FORMAT_VTABLE, FORMAT_VTABLE + 16)), UC_PROT_READ, reuse_pages=True)
        slots = struct.unpack("<2Q", read_rva(image, FORMAT_VTABLE, 16))
        self.put(FORMAT_VTABLE, "2Q", *(slot - image.OPTIONAL_HEADER.ImageBase for slot in slots))
        self.machine.mem_write(DOUBLE_FORMAT, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.format_percentage, begin=DOUBLE_FORMAT, end=DOUBLE_FORMAT)
        self.machine.hook_add(UC_HOOK_CODE, self.note_writer, begin=WRITE_SECTION, end=WRITE_SECTION)

    def format_percentage(self, uc, address, size, data):
        formatter, destination, capacity = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        template, value = self.get(formatter + 8, "Qd")
        assert bytes(uc.mem_read(template, 10)) == b" (%.1f%%)\0"
        output = f" ({value:.1f}%)".encode("ascii")
        assert len(output) < capacity
        uc.mem_write(destination, output + b"\0")
        uc.reg_write(UC_X86_REG_RAX, len(output))

    def note_writer(self, uc, address, size, data):
        section, vector = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX))
        begin, end = self.get(vector, "2Q")
        assert begin <= end and (end - begin) % 8 == 0
        moved = [self.keys[self.get(row, "Q")[0]] for row in range(begin, end, 8)]
        self.outputs.append((section, moved, uc.reg_read(UC_X86_REG_R8)))

    def run(self, counts, immovable, valid, mode, inplace, has_relocations):
        context, state, error, source, streams = self.prepare_handoff(counts, immovable, valid)
        absolute, _, _ = self.prepare_zero_context(context, False)
        source_bytes = self.reserve(0x800)
        self.machine.mem_write(source_bytes, SOURCE_BYTES[:0x800])
        self.put(source + 0x38, "2Q", source_bytes, 0x800)
        references = tuple((name, name, 1) for name in NAMES) if has_relocations else ()
        original_relocations, _ = self.prepare_relocations(source, POSITIONS, True, references=references)
        for obj, name in self.keys.items():
            self.put(obj + 0x40, "H", ALIGNMENTS[name])
        self.put(ALLOW_NAMES, "2Q", 0, 0)
        self.put(SKIP_NAMES, "2Q", 0, 0)
        self.put(MAX_SYMBOLS, "I", UINT32_MAX)
        self.put(MAX_BYTES, "I", UINT32_MAX)
        self.put(ARCHITECTURE, "I", 0x26)
        self.outputs = []
        self.run_driver(context, state, error, mode, inplace, RETURN)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN and self.machine.reg_read(UC_X86_REG_RAX) == error
        assert self.get(error, "Q") == (0,) and self.queued and not self.locked
        ((destination, moved, writer_inplace),) = self.outputs
        split, ranked, names, messages, scores = expected(counts, immovable, valid, mode, inplace)
        assert writer_inplace == inplace and (destination != source) == split
        assert self.scores == scores and moved == [name for name, _ in ranked if name != immovable]
        sizes = {name: size if count else 8 for name, count, size in zip(NAMES, counts, SIZES, strict=True)}
        offsets, packed = {}, bytearray()
        for name in moved:
            alignment = ALIGNMENTS[name]
            offset = (len(packed) + alignment - 1) // alignment * alignment
            packed.extend(bytes(offset - len(packed)))
            position = POSITIONS[name]
            packed.extend(SOURCE_BYTES[position:position + sizes[name]])
            offsets[name] = offset

        for obj, name in self.keys.items():
            assert self.get(obj + 0x28, "Q") == (source,)
            assert self.get(obj + 0x48, "2Q") == ((destination, offsets[name]) if name in offsets else
                                                  (source, POSITIONS[name]))
        if split:
            assert self.get(source + 0x38, "2Q") == (source_bytes, 0x800)
            assert self.read_relocations(source) == [(address, *fields) for address, _, fields in original_relocations]
        assert (self.section_name(destination + 8), self.section_name(destination + 0xD0),
                self.section_name(source + 0xD0)) == names

        wanted = sorted((address + offsets.get(owner, POSITIONS[owner]) - POSITIONS[owner], *fields)
                        for address, owner, fields in original_relocations if owner in offsets or inplace)
        relocations = self.read_relocations(destination)
        logical_length = len(packed)
        if not wanted:
            ((address, symbol, kind, addend, value),) = relocations
            assert (address, kind, addend, value) == (logical_length, 1, 0xDEADBEEF, 0)
            entry, = self.get(symbol - 8, "Q")
            assert bytes(self.machine.mem_read(entry + 0x18, 5)) == b"Zero\0"
            tree, = self.get(context + 0x2D8, "Q")
            first, = self.get(tree, "Q")
            data, = self.get(first + 0x28, "Q")
            assert self.get(data + 0x28, "3Q") == (absolute, 0, 0)
            packed.extend(bytes(8))
        else:
            assert relocations == wanted
        pointer, length = self.get(destination + 0x38, "2Q")
        assert self.get(destination + 0x108, "2Q") == (pointer, length)
        assert self.get(destination + 0x144, "B") == (1,)
        assert bytes(self.machine.mem_read(pointer, length)) == packed
        selected = sum(count for name, count in ranked if name in offsets)
        total = sum(count for _, count in ranked)
        lines = tuple(bytes(self.machine.mem_read(buffer, self.get(stream + 0x20, "Q")[0] - buffer)).decode("ascii")
                      for stream, buffer in streams)
        assert lines[1] == "" and lines[0].startswith(messages[0])
        assert f"{len(moved)} symbols, {selected}/{total} " in lines[0]
        assert lines[0].endswith(f" events, {logical_length} hot bytes\n")
        return split, offsets, length, tuple(row[0] for row in relocations), not bool(wanted)


def compare(image):
    probe = ReorderDataDriverProbe(image)
    profiles = ((13, 70, None), (13, 0, 70), (None, 0, None), (100, 50, 20))
    cases, data_bytes, relocation_rows, synthesized, witnesses = 0, 0, 0, 0, []
    for counts, fixed, valid, mode, inplace, relocs in product(
        profiles, (None, "second"), (False, True), (0, 1), (0, 1), (False, True),
    ):
        split, moved, size, offsets, fallback = probe.run(counts, fixed, valid, mode, inplace, relocs)
        cases += 1
        data_bytes += size
        relocation_rows += len(offsets)
        synthesized += fallback
        if valid and counts == profiles[0] and (fixed is None or inplace):
            witnesses.append(dict(immovable=fixed, mode=mode, requested_inplace=bool(inplace), split=split,
                                  output_offsets=moved, data_size=size, relocation_offsets=offsets, zero_relocation=fallback))
    return dict(cases=cases, section_bytes=data_bytes, relocation_rows=relocation_rows,
                synthesized=synthesized, witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
