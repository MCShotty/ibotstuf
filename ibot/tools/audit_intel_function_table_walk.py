"""Replay the native writer's function and jump-table registry traversal."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ

from .audit_intel_function_data import (
    BINARY_CONTEXT, CONTROLLER, DATA_BLOCKS, EXPRESSIONS, FUNCTION, LABELS, METADATA, META_HEAD, FunctionData,
)
from .audit_intel_function_data_emission import WRITER
from .audit_intel_function_emission_order import RANGES as FUNCTION_ORDER_RANGES
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_mixed_table_output import FORMATS, MixedTableWriter
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pic_index_execution import TABLE_RVA
from .audit_intel_pic_table_emission import INIT_OPCODES, LAYOUT_BASE, ORIGINAL_BASE, PIC_OPCODE
from .audit_intel_pic_table_lowering import START as TABLE_LOOP, TableRecord
from .audit_intel_x86_shortening import map_ranges


FUNCTION_LOOP = (INIT_OPCODES[1], TABLE_LOOP)
LOOP_END, NO_FUNCTIONS = 0x15330C, 0x15407C
MISSING_METADATA = 0x15284A
FUNCTION_OFFSETS = (0x1000, 0x2500, 0x3800)
FUNCTION_INDICES = (9, 2, 5)
TABLES = tuple(TableRecord(TABLE_RVA + shift, offsets, offsets, bias, pic)
               for shift, (offsets, bias, pic) in zip((0x80, 0x20, 0xE0), FORMATS.values(), strict=True))
TABLE_GROUPS = ((TABLES[::2], (), TABLES[1:2]), (TABLES[1:], TABLES[:1], ()))
RANGES = {
    "walk_writer_function_registry": FUNCTION_LOOP,
    "insert_metadata_tree_key": FUNCTION_ORDER_RANGES["insert_metadata_tree_key"],
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x15268B, "rax, qword ptr [rax + 0xb0]"), (0x152698, hex(NO_FUNCTIONS)),
        (0x1526E1, hex(LOOP_END)), (0x1526E7, "byte ptr [rcx + 0x121], 0"),
        (0x1527EA, "0x11f020"), (0x1528F7, "0xda8e0"), (0x152902, "0xa0cc0"),
        (0x15290E, "rcx, qword ptr [rax + 0x3d0]"), (0x152928, "rax, 0x28"),
    ):
        assert instructions[site].op_str == operands, hex(site)
    assert image.get_string_at_rva(rip_target(instructions[0x1528A3], 1)) == (
        b"function_table_.address_index_map_.contains(function_offset)"
    )
    return ranges


class FunctionTableWalk(MixedTableWriter):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (LOOP_END, LOOP_END + 1), (NO_FUNCTIONS, NO_FUNCTIONS + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def initialize_writer(self, capacity, metadata, prefix):
        self.put(FRAME + 0x3B8, "Q", FUNCTION - 0x28)
        assert prefix % 8 == 0
        prior = (FunctionData(2, 0, LABELS, (0x9090909090909090,) * (prefix // 8)),) if prefix else ()
        self.lower(prior, capacity=0, first_block=0, asm_flag=0)
        leading = self.pointers(DATA_BLOCKS)
        self.put(FUNCTION + 0x2B, "B", 1)
        if leading:
            self.put(self.read_tree(META_HEAD)[leading[0]] + 0x30, "Q", 0)
        self.diagnostics = []
        self.put(CONTROLLER + 0x90, "Q", ORIGINAL_BASE)
        self.put(FRAME + 0x278, "Q", CONTROLLER + 0x228)
        self.put(FRAME + 0x298, "Q", METADATA)
        for vector, blocks in ((CONTROLLER + 0x228, leading), (CONTROLLER + 0x290, ()), (WRITER + 0x78, ())):
            size = len(blocks) + capacity
            begin = self.reserve(8 * size) if size else 0
            if blocks:
                self.put(begin, f"{len(blocks)}Q", *blocks)
            self.put(vector, "3Q", begin, begin + 8 * len(blocks), begin + 8 * size)
        for tree, entries in ((CONTROLLER + 0x338, ()), (WRITER + 0x50, tuple(metadata.items()))):
            head = self.reserve((1 + len(entries)) * NODE_SIZE)
            put_address_tree(self, head, entries)
            self.put(tree, "2Q", head, len(entries))
        empty, buckets = self.reserve(0x20), self.reserve(0x10)
        self.put(BINARY_CONTEXT + 0x2F0, "Q", empty)
        self.put(BINARY_CONTEXT + 0x300, "4Q", buckets, buckets + 16, buckets + 16, 0)
        self.put(buckets, "2Q", empty, empty)
        return leading

    def walk(self, groups, ignored, capacity, missing, *, prefix=0):
        offsets = FUNCTION_OFFSETS[:len(groups)]
        indices = dict(zip(offsets, FUNCTION_INDICES[:len(groups)], strict=True))
        metadata = {offset: index for offset, index in indices.items() if offset not in missing}
        leading = self.initialize_writer(capacity, metadata, prefix)
        node_size = 0x480
        head = self.reserve((1 + len(groups)) * node_size)
        owners = put_address_tree(self, head, ((ORIGINAL_BASE + offset, 0) for offset in offsets), stride=node_size)
        self.put(BINARY_CONTEXT + 0xB0, "2Q", head, len(owners))
        target_symbols, expected = {}, []
        for offset, records in zip(offsets, groups, strict=True):
            address = ORIGINAL_BASE + offset
            function = owners[address]
            records = sorted(records)
            registry = self.reserve((1 + len(records)) * NODE_SIZE)
            placed = tuple(self.seed_table_record(row, target_symbols, LAYOUT_BASE) for row in records)
            put_address_tree(self, registry, ((row.address, values[0]) for row, values in zip(records, placed, strict=True)))
            self.put(function + 0x60, "Q", address)
            self.put(function + 0x2B, "B", 2)
            self.put(function + 0xF9, "B", 0x80 if offset in ignored else 0)
            self.put(function + 0x3A8, "2Q", registry, len(records))
            if offset not in ignored:
                expected.extend((offset, row, values) for row, values in zip(records, placed, strict=True))

        self.run_span(INIT_OPCODES[0], LOOP_END if owners else NO_FUNCTIONS)
        active = tuple(offset for offset in offsets if offset not in ignored)
        assert self.diagnostics == [MISSING_METADATA] * sum(offset in missing for offset in active)
        assert not self.locked
        assert self.pointers(WRITER + 0x78) == tuple(metadata.get(offset, 0) for offset in active)
        metadata_head, metadata_count = self.get(WRITER + 0x50, "2Q")
        expected_metadata = metadata | {offset: 0 for offset in active if offset in missing}
        assert metadata_count == len(expected_metadata) and self.read_tree(metadata_head) == expected_metadata
        tables = self.pointers(CONTROLLER + 0x290)
        blocks = leading + tables
        assert blocks == self.pointers(CONTROLLER + 0x228) and len(tables) == len(expected)
        assert self.get(CONTROLLER + 0x60, "Q") == (blocks[0] if blocks else 0,)
        symbols, = self.get(CONTROLLER + 0x338, "Q")
        assert self.read_tree(symbols) == {values[1]: block for block, (_, _, values) in zip(tables, expected, strict=True)}
        descriptors = self.read_tree(META_HEAD)
        assert descriptors.keys() == set(blocks)
        result, lowered = [], []
        for ordinal, (block, (offset, row, (_, label, anchor, targets))) in enumerate(zip(tables, expected, strict=True), len(leading)):
            assert self.get(block + 0x68, "2Q") == (owners[ORIGINAL_BASE + offset], label)
            assert self.get(descriptors[block], "B3xI") == (1, 8)
            assert self.get(descriptors[block] + 0x30, "Q") == (ordinal,)
            begin, end, limit = self.get(block, "3Q")
            assert end == begin + 32 * len(targets) <= limit
            opcode = PIC_OPCODE if row.pic else 0x4D74
            for index, target in enumerate(targets):
                inst = begin + 32 * index
                actual, flags, location, operands, count, _ = self.get(inst, "2I2Q2I")
                assert (actual, flags, location, count) == (opcode, 0, 0, 2)
                for slot, symbol in enumerate((target, anchor)):
                    kind, expression = self.get(operands + 16 * slot, "B7xQ")
                    assert kind == SYMBOL and self.get(expression, "B3xI2Q") == (2, 0, 0, symbol)
                    assert EXPRESSIONS <= expression < EXPRESSIONS + 0x1000
            result.append((offset, row.address, opcode, len(targets)))
            lowered.append((row, block, tuple(range(begin, end, 32))))
        return active, tuple(result), tuple(lowered), leading[0] if leading else None


def compare(image):
    probe = FunctionTableWalk(image)
    totals, witnesses, digest = Counter(), {}, hashlib.sha256()
    layouts = (*TABLE_GROUPS, ((), (), ()), ())
    for groups, capacity in product(layouts, (0, 8)):
        offsets = FUNCTION_OFFSETS[:len(groups)]
        for bits, missing in product(range(1 << len(groups)), ((), offsets[::2]) if groups else ((),)):
            ignored = tuple(offset for i, offset in enumerate(offsets) if bits & (1 << i))
            active, output, _, _ = probe.walk(groups, ignored, capacity, missing)
            totals.update(runs=1, source_functions=len(groups), active_functions=len(active), ignored_functions=len(ignored),
                          source_tables=sum(map(len, groups)), lowered_tables=len(output),
                          absolute_tables=sum(row[2] == 0x4D74 for row in output),
                          pic_tables=sum(row[2] == PIC_OPCODE for row in output),
                          items=sum(row[3] for row in output), metadata_diagnostics=len(probe.diagnostics))
            witness = dict(active=active, ignored=ignored, missing=missing, emitted=output)
            digest.update(repr(witness).encode("ascii"))
            witnesses.setdefault(f"{len(groups)}_{len(output)}_{len(ignored)}_{len(probe.diagnostics)}", witness)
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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["pic-table-lowering.json", "function-emission-order.json"],
                  fixtures=["native function-address tree with supplied owner states and bound table labels",
                            "writer metadata indices and empty or reserved output vectors",
                            "missing-index assertion callbacks return to the native map insertion"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
