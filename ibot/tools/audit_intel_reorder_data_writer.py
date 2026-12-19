"""Replay Intel's reordered section bytes and relocation records."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RIP

from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_reorder_data_placement import (
    ALIGNMENTS, ITEMS, UINT32_MAX, WRITE_SECTION, ReorderDataPlacementProbe,
)
from .audit_intel_reorder_data_rank import SECTION_BASE
from .audit_intel_x86_shortening import map_ranges


RETURN_FROM_WRITER = 0x38B4F2
STREAM_VTABLE, MALLOC = 0x1EC77C8, 0x3BA338
RANGES = {
    "remap_non_jump_table_relocations": (0x3B36E0, 0x3B3919),
    "write_packed_section_and_replace_relocations": (0x3B3B00, 0x3B3E5C),
    "find_data_at_source_relocation_address": (0x2FA1A0, 0x2FA2A1),
    "check_output_offset_and_section": (0x7D1980, 0x7D199E),
    "append_bytes_to_output_string": (0x36200, 0x363B2),
    "destroy_original_relocation_subtree": (0x13F710, 0x13F763),
}
SUPPORT = ((0x2C0000, 0x2C2000), (0x173A30, 0x173A39), (0x283AD0, 0x283D2B))
SOURCE_BYTES = bytes(((i * 131) ^ (i >> 4)) & 0xFF for i in range(0x900))
RELOCATIONS = (
    ("fixed", "fixed", 1), ("absolute", "absolute", 2), ("skip_me", "skip_me", 3),
    ("large", "large", 0), ("child", "large", 0), ("child", "large", 0), ("jump", "jump", 1),
    ("large", "large", 10), ("small", "small", 3), ("tail", "tail", 4), ("cold", "cold", 1),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x3B374E, "call", "0x2fa1a0"), (0x3B378C, "call", "0x7d1980"), (0x3B3795, "test", "r12b, r12b"),
        (0x3B37BC, "sub", "rax, qword ptr [rdi + 0x30]"),
        (0x3B3B3B, "call", "0x3b36e0"), (0x3B3C96, "call", "0x2c0510"),
        (0x3B3CC4, "call", "0x2c0590"), (0x3B3DC0, "mov", "qword ptr [r12 + 0x110], rdx"),
    ):
        entry = instructions[site]
        assert (entry.mnemonic, entry.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["native count-ranked placement and source bytes",
                                         "input relocation records that each belong to a source object",
                                         "runtime memory allocation and byte movement"],
                empty_output_relocation_tree_exercised=False)


class ReorderDataWriterProbe(ReorderDataPlacementProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT, (MALLOC, MALLOC + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((STREAM_VTABLE, STREAM_VTABLE + 0x58), (0x1753750, 0x1753760)),
                   UC_PROT_READ, reuse_pages=True)
        self.machine.mem_write(MALLOC, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.allocate_contents, begin=MALLOC, end=MALLOC)
        slots = struct.unpack("<11Q", read_rva(image, STREAM_VTABLE, 0x58))
        self.put(STREAM_VTABLE, "11Q", *(slot - image.OPTIONAL_HEADER.ImageBase for slot in slots))

    def allocate_contents(self, uc, address, size, data):
        uc.reg_write(UC_X86_REG_RAX, self.reserve(max(1, uc.reg_read(UC_X86_REG_RCX))))

    def prepare_relocations(self, section, positions, repeats, references=RELOCATIONS):
        rows = sorted((positions[name] + delta, owner, (0xABC000 + i, 1 + i % 7, 0x6000 + 17 * i, 0x10000001 - i))
                      for i, (name, owner, delta) in enumerate(references) if repeats or i != 5)
        stride = 0x50
        head = self.reserve(stride)
        nodes = tuple(self.reserve(stride) for _ in rows)
        put_address_tree(self, head, ((offset, 0) for offset, _, _ in rows), stride=stride)
        for node, (_, _, fields) in zip(nodes, rows, strict=True):
            self.put(node + 0x28, "4Q", *fields)
        self.put(section + 0x70, "2Q", head, len(rows))
        return rows, (head, *nodes)

    def read_relocations(self, section):
        head, size = self.get(section + 0x70, "2Q")
        nodes, pending = [], []
        cursor = self.get(head + 8, "Q")[0]
        while pending or cursor != head:
            if cursor != head:
                assert len(pending) <= size
                pending.append(cursor)
                cursor, = self.get(cursor, "Q")
                continue
            cursor = pending.pop()
            nodes.append(self.get(cursor + 0x20, "5Q"))
            assert len(nodes) <= size
            cursor, = self.get(cursor + 0x10, "Q")
        assert len(nodes) == size
        return nodes

    def emit_selected(self, output, original_nodes):
        self.machine.ctl_flush_tb()
        self.machine.emu_start(WRITE_SECTION, RETURN_FROM_WRITER, count=500_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN_FROM_WRITER
        assert all(node not in self.allocations for node in original_nodes)
        pointer, size = self.get(output + 0x38, "2Q")
        assert self.get(output + 0x108, "2Q") == (pointer, size)
        assert self.get(output + 0xF8, "Q") == (size,) and self.get(output + 0x144, "B") == (1,)
        return bytes(self.machine.mem_read(pointer, size)), self.read_relocations(output)

    def write(self, alignments, policy, repeats, inplace):
        max_symbols, allow, skip = policy
        context, state, section, output, objects, start, end = self.prepare_placement(
            alignments, max_symbols, UINT32_MAX, allow, skip, inplace,
        )
        positions = {name: self.get(obj + 0x30, "Q")[0] - SECTION_BASE for name, obj in objects.items()}
        sizes = {name: self.get(obj + 0x38, "Q")[0] for name, obj in objects.items()}
        contents = self.reserve(len(SOURCE_BYTES))
        self.machine.mem_write(contents, SOURCE_BYTES)
        self.put(output, "Q", context)
        self.put(output + 0x38, "4Q", contents, len(SOURCE_BYTES), SECTION_BASE, len(SOURCE_BYTES))
        rows, original_nodes = self.prepare_relocations(output, positions, repeats)
        self.reach_writer(context, state, output, start, end, inplace)
        moved, _, _ = self.read_placement(section, output, objects)
        expected_bytes, expected_relocations = bytearray(), []
        for name, offset in moved:
            assert offset >= len(expected_bytes)
            expected_bytes.extend(bytes(offset - len(expected_bytes)))
            source = positions[name]
            expected_bytes.extend(SOURCE_BYTES[source:source + sizes[name]])
        new_offsets = dict(moved)
        for offset, owner, fields in rows:
            if owner == "jump" or (owner not in new_offsets and not inplace):
                continue
            delta = new_offsets.get(owner, positions[owner]) - positions[owner]
            expected_relocations.append((offset + delta, *fields))
        assert expected_relocations
        contents, relocations = self.emit_selected(output, original_nodes)
        assert contents == expected_bytes and relocations == sorted(expected_relocations, key=lambda row: row[0])
        return moved, contents, relocations


def compare(image):
    probe = ReorderDataWriterProbe(image)
    policies = ((UINT32_MAX, (), ()), (1, (), ()), (2, (), ()), (UINT32_MAX, ("selected_alias",), ()),
                (UINT32_MAX, (), ("large",)), (UINT32_MAX, ("large",), ()))
    cases, lengths, records, witnesses = 0, 0, 0, []
    for alignment, policy, repeats, inplace in product(ALIGNMENTS, policies, (False, True), (0, 1)):
        alignments = dict(zip(("skip_me", "large", "small", "tail"), alignment, strict=True))
        moved, data, relocated = probe.write(alignments, policy, repeats, inplace)
        cases += 1
        lengths += len(data)
        records += len(relocated)
        if alignment == ALIGNMENTS[1] and policy == policies[0] and repeats:
            witnesses.append(dict(inplace=inplace, placed=moved, contents=data.hex(), relocations=relocated))
    return dict(cases=cases, section_bytes=lengths, relocation_records=records, witnesses=witnesses)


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
