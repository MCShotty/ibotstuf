"""Lower bound PIC table records with Intel's native writer and verify their data bytes."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_tables import REGISTER_SETS, TARGET_PATTERNS, DecodedJumpTables
from .audit_intel_function_data import (
    ASM, BINARY_CONTEXT, BLOCKS, CONTROLLER, DATA_BLOCKS, EXPRESSIONS, FUNCTION, LABELS, MC_CONTEXT, METADATA, META_HEAD,
    SECTION, FunctionData,
)
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pic_index_execution import TABLE_RVA
from .audit_intel_pic_table_emission import INIT_OPCODES, LAYOUT_BASE, ORIGINAL_BASE, PIC_OPCODE, PicDataWriter
from .audit_intel_runtime_relocations import RuntimeRelocationProbe
from .audit_intel_x86_shortening import map_ranges


START, DONE = 0x152940, 0x1526FC
SUCCESSOR = (0x152935, START)
RANGES = {
    "lower_registered_jump_tables_in_order": (START, 0x15330C),
}


class TableRecord(NamedTuple):
    address: int
    labels: tuple[int, ...]
    offsets: tuple[int, ...]
    bias: int
    pic: bool


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x1529D7, "call", "0x141970"), (0x152BAF, "mov", "r14, qword ptr [rbx + 0x68]"),
        (0x152D38, "mov", "eax, dword ptr [rax + 0x2e8]"), (0x152D13, "mov", "eax, dword ptr [rax + 0x2ec]"),
        (0x152F02, "call", "0x2b8f50"), (0x153042, "call", "0x2b8f50"), (0x1530B1, "call", "0x2b8f50"),
        (0x1531D8, "call", "0x141bb0"), (0x152E2D, "call", "0xa0cc0"), (0x152E47, "call", "0x141f00"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return ranges


class NativePicTableLowerer(PicDataWriter):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), SUCCESSOR, (DONE, DONE + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def lock(self, uc, address, size, data):
        assert not self.locked and uc.reg_read(x86.UC_X86_REG_RCX) == BINARY_CONTEXT + 0x328
        self.locked = True

    def unlock(self, uc, address, size, data):
        assert self.locked and uc.reg_read(x86.UC_X86_REG_RCX) == BINARY_CONTEXT + 0x328
        self.locked = False

    def lower_table(self, labels, placed_cases, bias, prefix, capacity, asm_flag, *, pic=True, layout_base=LAYOUT_BASE,
                    leading_bytes=None):
        record = TableRecord(TABLE_RVA, labels, placed_cases, bias, pic)
        lowered, leading = self.lower_tables((record,), prefix, int(bool(capacity)), asm_flag,
                                             layout_base=layout_base, leading_bytes=leading_bytes)
        (block, instructions), = lowered
        return block, instructions, leading

    def seed_table_record(self, record, target_symbols, layout_base):
        table, section_label, anchor = self.reserve(0xC8), self.reserve(0x30), self.reserve(0x30)
        self.put(section_label, "Q", SECTION)
        self.put(anchor + 0x18, "Q", ORIGINAL_BASE)
        assert record.pic or not record.bias
        self.put(table + 0x58, "q", record.bias)
        self.put(table + 0x68, "Q", anchor if record.bias else 0)
        self.put(table + 0x80, "B", int(record.pic))
        for source_label, offset in zip(record.labels, record.offsets, strict=True):
            if source_label not in target_symbols:
                target_symbols[source_label] = self.reserve(0x30)
                self.put(target_symbols[source_label] + 0x18, "Q", layout_base + offset)
            assert self.get(target_symbols[source_label] + 0x18, "Q") == (layout_base + offset,)
        targets = tuple(target_symbols[label] for label in record.labels)
        if targets:
            positions = self.reserve(8 * len(targets))
            self.put(positions, f"{len(targets)}Q", *targets)
            self.put(table + 0x88, "3Q", positions, positions + 8 * len(targets), positions + 8 * len(targets))
        label_tree = self.reserve(2 * NODE_SIZE)
        put_address_tree(self, label_tree, ((0, section_label),))
        self.put(table + 0xB8, "2Q", label_tree, 1)
        return table, section_label, anchor if record.bias else section_label, targets

    def lower_tables(self, records, prefix, capacity, asm_flag, *, layout_base=LAYOUT_BASE, leading_bytes=None):
        assert prefix % 8 == 0 and records and len({row.address for row in records}) == len(records)
        records = sorted(records)
        if leading_bytes is None:
            leading_bytes = b"\x90" * prefix
        assert len(leading_bytes) == prefix
        prior_data = (FunctionData(2, 0, LABELS, struct.unpack(f"<{prefix // 8}Q", leading_bytes)),) if prefix else ()
        self.put(FRAME + 0x3B8, "Q", FUNCTION - 0x28)
        self.lower(prior_data, capacity=len(prior_data) + capacity, first_block=0, asm_flag=asm_flag)
        leading = self.pointers(BLOCKS)
        assert len(leading) == len(prior_data)
        self.diagnostics = []
        target_symbols = {}
        placements = tuple(self.seed_table_record(record, target_symbols, layout_base) for record in records)
        registry = self.reserve((1 + len(records)) * NODE_SIZE)
        put_address_tree(self, registry, ((record.address, row[0]) for record, row in zip(records, placements, strict=True)))
        first, = self.get(registry, "Q")

        symbols, empty_map, bucket = (self.reserve(size) for size in (NODE_SIZE, 0x20, 0x10))
        self.put(CONTROLLER + 0x338, "2Q", symbols, 0)
        put_address_tree(self, symbols, ())
        self.put(BINARY_CONTEXT + 0x2F0, "Q", empty_map)
        self.put(BINARY_CONTEXT + 0x300, "4Q", bucket, bucket + 16, bucket + 16, 0)
        self.put(bucket, "2Q", empty_map, empty_map)
        self.put(MC_CONTEXT + 0xE8, "2Q", EXPRESSIONS, EXPRESSIONS + 0x1000)
        self.machine.mem_write(EXPRESSIONS, bytes(0x1000))
        self.put(ASM + 0x12, "B", asm_flag)
        self.put(FRAME + 0x208, "Q", FUNCTION)
        self.put(FRAME + 0x278, "5Q", DATA_BLOCKS, CONTROLLER + 0x338, BLOCKS, registry, METADATA)
        self.run_span(*INIT_OPCODES)
        self.run_span(START, DONE, ((x86.UC_X86_REG_RAX, first), (x86.UC_X86_REG_RDI, FRAME + 0x2A0),
                                   (x86.UC_X86_REG_R13, FRAME + 0x2A0)))
        assert not self.diagnostics and not self.locked
        output = self.pointers(BLOCKS)
        assert output[:len(leading)] == leading and len(output) == len(leading) + len(records)
        assert self.pointers(DATA_BLOCKS) == output and self.get(CONTROLLER + 0x60, "Q") == (output[0],)
        blocks = output[len(leading):]
        assert self.read_tree(symbols) == {row[1]: block for row, block in zip(placements, blocks, strict=True)}
        metadata = self.read_tree(META_HEAD)
        result = []
        for record, (_, section_label, anchor, targets), block in zip(records, placements, blocks, strict=True):
            descriptor = metadata[block]
            assert self.get(descriptor, "B3xI") == (1, 8) and self.get(descriptor + 0x30, "Q") == (3,)
            assert self.get(block + 0x68, "2Q") == (FUNCTION, section_label)
            begin, end, limit = self.get(block, "3Q")
            assert end == begin + 32 * len(targets) <= limit
            instructions = tuple(range(begin, end, 32))
            expected_opcode = PIC_OPCODE if record.pic else 0x4D74
            for instruction, target in zip(instructions, targets, strict=True):
                opcode, flags, location, operand, count, capacity = self.get(instruction, "2I2Q2I")
                assert (opcode, flags, location) == (expected_opcode, 0, 0) and count == 2 <= capacity
                for i, symbol in enumerate((target, anchor)):
                    kind, pointer = self.get(operand + 16 * i, "B7xQ")
                    assert kind == SYMBOL and EXPRESSIONS <= pointer < EXPRESSIONS + 0x1000
                    assert self.get(pointer, "B3xI2Q") == (2, asm_flag << 16, 0, symbol)
            result.append((block, instructions))
        return tuple(result), leading[0] if leading else None


class TableLoweringReplay(DecodedJumpLabels):
    def __init__(self, image):
        super().__init__(image, on_binding=self.emit_table)
        self.writer, self.runtime = NativePicTableLowerer(image), RuntimeRelocationProbe(image)
        self.output_stats, self.output_witnesses, self.output_digest = Counter(), {}, hashlib.sha256()

    def register_decoded(self, *args):
        record = super().register_decoded(*args)
        self.bound_table = record[0]
        return record

    def emit_table(self, _transfer, labels, edges, _index, _fetches, _source):
        bias, = self.get(self.bound_table + 0x58, "q")
        assert bias in (0, TABLE_RVA) and self.get(self.bound_table + 0x80, "B") == (1,)
        start, _, _ = self.get(self.bound_table + 0x88, "3Q")
        assert self.get(start, f"{len(labels)}Q") == labels
        cases = tuple(offset for _, offset in edges)
        for prefix, capacity, asm_flag in product((0, 0x100), (0, 0x100), (0, 1)):
            block, instructions, leading = self.writer.lower_table(labels, cases, bias, prefix, capacity, asm_flag)
            data, values, rows = self.writer.emit_pic_block(block, instructions, prefix, capacity, leading_block=leading)
            table_label, = self.writer.get(block + 0x70, "Q")
            assert self.writer.get(table_label + 0x18, "Q") == (LAYOUT_BASE + prefix,)
            anchor = ORIGINAL_BASE if bias else LAYOUT_BASE + prefix
            assert values == tuple(LAYOUT_BASE + offset - anchor for offset in cases), (bias, prefix, values)
            expected_rows = tuple((5 if bias else 6, 1, 1, target, field, field, 0 if bias else prefix)
                                  for slot, target in enumerate(cases) for field in (prefix + slot * 4,))
            assert rows == expected_rows
            for base in BASES:
                translated = base + 0x46000
                accepted, output = self.runtime.apply(rows, (), base, translated, body=data)
                expected = bytearray(data)
                assert apply_runtime_relocations(expected, rows, (), base, translated)
                assert accepted and output == expected
                resolved = struct.unpack_from(f"<{len(cases)}i", output, prefix)
                assert resolved == tuple(offset + (translated - base if bias else -prefix) for offset in cases)
                self.output_digest.update(output)
                self.output_stats.update(runtime_replays=1, runtime_entries=len(rows))
            repeats = len(cases) - len(set(labels))
            self.output_stats.update(lowered_tables=1, lowered_entries=len(cases), repeated_entries=repeats,
                                     original_base_tables=bool(bias), table_base_tables=not bias,
                                     negative_words=sum(value < 0 for value in values))
            snapshot = dict(bias=bias, cases=cases, prefix=prefix, reserve=capacity, asm_flag=asm_flag, words=values, relocations=rows)
            self.output_witnesses.setdefault(f"{bias}_{len(cases)}_{prefix}_{bool(repeats)}", snapshot)


def compare(image):
    replay = TableLoweringReplay(image)
    discovery = DecodedJumpTables(image, on_discovery=replay.replay)
    for registers, swapped, bias, targets in product(REGISTER_SETS[:2], (False, True), (0, TABLE_RVA), TARGET_PATTERNS):
        discovery.replay(registers, swapped, True, False, bias, 9, targets)
    assert replay.output_stats["lowered_tables"] == 8 * replay.totals["tables"]
    assert all(replay.output_stats[name] for name in ("repeated_entries", "original_base_tables", "table_base_tables", "negative_words"))
    return dict(totals=dict(replay.output_stats), witnesses=replay.output_witnesses, result_sha256=replay.output_digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["decoded-jump-labels.json", "pic-table-emission.json"],
                  fixtures=["native bound labels and bias copied into the original registry layout with supplied placement addresses",
                            "native block and operand construction, table emission and relocation in private buffers"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
