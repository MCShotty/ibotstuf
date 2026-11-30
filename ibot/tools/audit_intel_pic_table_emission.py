"""Stage and resolve Intel's four-byte PIC jump-table entries and relocation records."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn.x86_const import UC_X86_REG_R13, UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RDI, UC_X86_REG_RDX

from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_function_data import CONTROLLER, DATA_BLOCKS, FUNCTION, LABELS, META_HEAD, METADATA, FunctionData
from .audit_intel_function_data_emission import (
    APPEND, APPENDED, BY_INSTRUCTION, EXTRA_LABELS, LAYOUT_BASE, PREPARE, PREPARED, RELOCATION_FLAG, RESOLVE, RESOLVED, WRITER,
    FunctionDataEmissionProbe,
)
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_runtime_relocations import RuntimeRelocationProbe


PIC_OPCODE, PIC_FIXUP = 0x4D73, 0x526
INIT_OPCODES = (0x152665, 0x15267D)
QUEUE_TEST = (0x1579E6, 0x157A01)
ORIGINAL_BASE = LAYOUT_BASE - 0x2000
RANGES = {
    "set_jump_table_data_opcodes": INIT_OPCODES,
    "stage_pic_data_and_fixup": (0x1544C2, 0x15459D),
    "resolve_pic_data_and_make_relocation": (0x157B1D, 0x157E38),
    "original_base_pic_relocation": (0x157A21, 0x157A6F),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert instructions[INIT_OPCODES[0]].operands[1].imm & 0xFFFFFFFF == PIC_OPCODE
    assert image.get_string_at_rva(rip_target(instructions[0x157B8F], 1)) == b"kind == jump_table_item_pic_fixup_kind"
    for site, mnemonic, operands in (
        (0x157B1E, "cmp", "edi, dword ptr [rcx + 0x2f0]"), (0x157DC7, "sub", "eax, dword ptr [rdi + 0x18]"),
        (0x157DD2, "mov", "dword ptr [rcx + rdx], eax"), (0x157E13, "cmp", "rcx, qword ptr [rax + 0x90]"),
        (0x157A21, "mov", "edx, 5"), (0x157E2E, "mov", "edx, 6"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return ranges


class PicDataWriter(FunctionDataEmissionProbe):
    code_ranges = {**FunctionDataEmissionProbe.code_ranges, **RANGES, "skip_empty_fixup_vector": QUEUE_TEST}

    def load_items(self, entries):
        self.put(FRAME + 0x3B8, "Q", FUNCTION - 0x28)
        self.lower((FunctionData(2, 0, LABELS, (0,) * len(entries)),), capacity=0, first_block=0, asm_flag=0)
        block, = self.pointers(DATA_BLOCKS)
        first, end = self.get(block, "2Q")
        assert end == first + 32 * len(entries)
        symbols = {}
        for address in dict.fromkeys(address for pair in entries for address in pair):
            symbol, expression = self.reserve(0x30), self.reserve(0x20)
            self.put(symbol + 0x18, "Q", address)
            self.put(expression, "B7xQQ", 2, 0, symbol)
            symbols[address] = expression
        for i, (target, anchor) in enumerate(entries):
            operand = self.reserve(32)
            self.put(first + 32 * i, "IIQQII", PIC_OPCODE, 0, 0, operand, 2, 2)
            self.put(operand, "B7xQB7xQ", SYMBOL, symbols[target], SYMBOL, symbols[anchor])
        self.run_span(*INIT_OPCODES)
        assert self.get(CONTROLLER + 0x2E8, "2I") == (PIC_OPCODE, 0x4D74)
        return block, tuple(range(first, end, 32))

    def emit_pic(self, entries, prefix, capacity):
        block, instructions = self.load_items(entries)
        return self.emit_pic_block(block, instructions, prefix, capacity)

    def emit_pic_block(self, block, instructions, prefix, capacity, *, leading_block=None, leading_bytes=None):
        data, fields = self.resolve_table_block(block, instructions, prefix, capacity, 4, PIC_FIXUP,
                                                leading_block=leading_block, leading_bytes=leading_bytes)
        assert not self.diagnostics and not self.data_rows(WRITER + 0xD8), (
            tuple(map(hex, self.diagnostics)), self.data_rows(WRITER + 0xD8), len(instructions), prefix,
        )
        values = tuple(self.get(field, "i")[0] for field in fields)
        return data, values, tuple(self.data_rows(WRITER + 0xF0))

    def prepare_tables(self, layout_base, *, block_vector=DATA_BLOCKS):
        self.put(FUNCTION + 0x2B, "B", 1)
        self.machine.mem_write(WRITER, bytes(0x1A0))
        self.put(CONTROLLER + 0x90, "Q", ORIGINAL_BASE)
        self.put(CONTROLLER + 0x2B0, "2Q", layout_base, layout_base)
        self.put(CONTROLLER + 0x300, "3Q", 0, 0, 0)
        for slot, head in ((0x248, EXTRA_LABELS), (0x358, BY_INSTRUCTION)):
            self.put(CONTROLLER + slot, "2Q", head, 0)
            put_address_tree(self, head, ())
        begin, end, _ = self.get(block_vector, "3Q")
        self.put(CONTROLLER + 0x228, "2Q", begin, end)
        self.put(FRAME + 0x290, "2Q", end, METADATA)
        self.diagnostics = []
        self.run_span(PREPARE, PREPARED, ((UC_X86_REG_RDI, begin), (UC_X86_REG_R13, FRAME + 0x2A0)))
        return self.read_tree(META_HEAD), self.read_tree(BY_INSTRUCTION)

    def resolve_table_items(self, relocation_flag):
        queue, end = self.get(CONTROLLER + 0x300, "2Q")
        if relocation_flag is not None:
            self.put(RELOCATION_FLAG, "B", relocation_flag)
        if queue == end:
            self.run_span(QUEUE_TEST[0], RESOLVED)
        else:
            self.run_span(RESOLVE, RESOLVED, ((UC_X86_REG_RAX, queue), (UC_X86_REG_RDX, 0), (UC_X86_REG_RBX, FRAME + 0x2A0)))

    def resolve_table_block(self, block, instructions, prefix, capacity, width, fixup_kind, *, leading_block=None,
                            leading_bytes=None, layout_base=LAYOUT_BASE, relocation_flag=0):
        if leading_bytes is None:
            leading_bytes = b"\x90" * prefix
        assert len(leading_bytes) == prefix
        num_entries = len(instructions)
        descriptors, pending = self.prepare_tables(layout_base)
        descriptor = descriptors[block]
        assert self.get(descriptor + 0x10, "Q") == (width * num_entries,)
        assert self.pointers(CONTROLLER + 0x300) == instructions
        supplied_bytes = prefix if leading_block is None else 0
        storage = self.reserve(capacity + supplied_bytes) if capacity + supplied_bytes else 0
        self.put(WRITER + 0x20, "3Q", storage, storage + supplied_bytes, storage + supplied_bytes + capacity)
        if leading_block is not None:
            self.put(FRAME + 0x230, "Q", leading_block)
            self.run_span(APPEND, APPENDED, ((UC_X86_REG_R13, 0), (UC_X86_REG_R15, 0)))
            assert self.machine.reg_read(UC_X86_REG_R13) == prefix
        elif supplied_bytes:
            self.machine.mem_write(storage, leading_bytes)
        self.put(FRAME + 0x230, "Q", block)
        self.run_span(APPEND, APPENDED, ((UC_X86_REG_R13, prefix), (UC_X86_REG_R15, 0)))
        storage, end, _ = self.get(WRITER + 0x20, "3Q")
        assert end - storage == prefix + width * num_entries
        data = bytes(self.machine.mem_read(storage, end - storage))
        assert data == leading_bytes + bytes(width * num_entries)

        fields = []
        for i, instruction in enumerate(instructions):
            fixup, count, _, site, size = self.get(pending[instruction], "QII2Q")
            assert (count, size) == (1, width)
            assert self.get(fixup, "2QI") == (instruction, layout_base + prefix + width * i, fixup_kind)
            fields.append(site)
        self.resolve_table_items(relocation_flag)
        assert bytes(self.machine.mem_read(storage, len(data))) == data
        return data, tuple(fields)


def compare(image):
    writer, runtime = PicDataWriter(image), RuntimeRelocationProbe(image)
    totals, witnesses, digest = Counter(), {}, hashlib.sha256()
    cases = ((0x150, 0x90, 0x190), (0x240, None, 0x120), (0x810, 0x810, 0x900))
    for offsets, base_offset, padding, capacity in product(cases, (None, 0, 0x200, 0x900), (0, 13), (0, 0x100)):
        anchor = ORIGINAL_BASE if base_offset is None else LAYOUT_BASE + base_offset
        entries = tuple((LAYOUT_BASE + dst if dst is not None else 0, anchor) for dst in offsets)
        body, values, records = writer.emit_pic(entries, padding, capacity)
        expected = tuple(target - anchor if target else 0 for target, _ in entries)
        assert values == expected, (offsets, base_offset, values, expected)
        wanted = tuple((5 if base_offset is None else 6, 1, 1, offset, field, field, base_offset or 0)
                       for i, offset in enumerate(offsets) if offset is not None for field in (padding + i * 4,))
        assert records == wanted, (records, wanted)
        for original, delta in product(BASES, (-0x18000, 0, 0x18000)):
            translated = original + delta
            expected = bytearray(body)
            assert apply_runtime_relocations(expected, records, (), original, translated)
            accepted, output = runtime.apply(records, (), original, translated, body=body)
            assert accepted and output == expected
            resolved = struct.unpack_from(f"<{len(offsets)}i", output, padding)
            assert resolved == tuple((offset + delta if base_offset is None else offset - base_offset)
                                     if offset is not None else 0 for offset in offsets)
            totals.update(runtime_applications=1, applied_fixups=len(records))
            digest.update(output)
        totals.update(table_writes=1, four_byte_entries=len(entries), unresolved_entries=len(entries) - len(records),
                      original_base_fixups=sum(row[0] == 5 for row in records), layout_base_fixups=sum(row[0] == 6 for row in records))
        record = dict(source_offsets=offsets, table_anchor_offset=base_offset, padding=padding, staged_values=values, fixups=records)
        witnesses.setdefault(f"{base_offset}_{len(records)}", record)
        digest.update(repr(record).encode("ascii"))
    return dict(totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["function-data-emission.json", "runtime-relocations.json"],
                  fixtures=["PIC data instructions with supplied destination and anchor symbol addresses",
                            "native staging, append and late fixup resolver followed by the native runtime relocation loop"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
