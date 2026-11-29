"""Replay Intel's transfer of CFG profile weights to jump-table entries."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE

from ..reference.profile_records import U64_MAX
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_profile_block_count_repair import FIX_BLOCK_COUNTS, INFER_FALL_THROUGHS
from .audit_intel_profile_count_initialization import ENTRY, ENTRY_FLOOR
from .audit_intel_profile_finalizer_pipeline import FinalizerProbe


MODE, JUMP_TABLES = 0x2218E38, 0x2201D80
BASE = 0x140011000
RANGES = {
    "lookup_jump_table_and_aggregate_source_edges": (0x5786C3, 0x57887C),
    "initialize_and_update_jump_table_entry_profiles": (0x57887C, 0x578A34),
    "register_indirect_call_promotion_mode": (0x21F4F5, 0x21F53B),
    "register_jump_table_support_level": (0x208F0D, 0x208F5E),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    options = {}
    for name, pointer, name_site, default_site, default in (
        ("indirect-call-promotion", MODE, 0x21F4F5, 0x21F534, 3),
        ("jump-tables", JUMP_TABLES, 0x208F0D, 0x208F57, 1),
    ):
        assert image.get_string_at_rva(rip_target(code[name_site], 1)) == name.encode("ascii")
        assert rip_target(code[default_site], 0) == pointer and code[default_site].operands[1].imm == default
        options[name] = dict(value_rva=pointer, default=default)
    assert rip_target(code[0x578866], 0) == MODE and rip_target(code[0x57886F], 0) == JUMP_TABLES
    for site, operands in (
        (0x578730, hex(0x30E7D0)), (0x578810, "r8, qword ptr [rdx + 0x70]"),
        (0x57885F, "qword ptr [rdi + 0xe0], rcx"), (0x578928, "qword ptr [rdi + 0x70]"),
        (0x5789C0, hex(0x2C4300)), (0x5789CF, "qword ptr [rdx + rsi + 8], rcx"),
        (0x5789DF, "qword ptr [rcx + rsi], rax"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges, options


class JumpTableCountProbe(FinalizerProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(JUMP_TABLES & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)

    def attach(self, offset, width, slots, split, edges, stats, quality, existing, alternate):
        function = self.setup_tail_fixture(quality, 73)
        self.function, self.phases = function, []
        self.seed_methods()
        self.put(function + 0x1C0, "B", 1)
        source, other, decoy = (self.reserve(0xD0) for _ in range(3))
        blocks = (source, other, decoy)
        owned = self.reserve(24)
        self.put(owned, "3Q", *blocks)
        self.put(function + 0x3E0, "QII", owned, 3, 3)
        for block in blocks:
            self.put(block + 0x68, "Q", function)
        self.put(source + 0x98, "Q", 97)
        self.seed_edges(source, tuple(blocks[dest] for dest, _, _ in edges), tuple((count, miss) for _, count, miss in edges))
        symbol_map, = self.get(function + 0x2A8, "Q")
        symbols = (0x5400110, 0x5400210, 0x5400310)
        for block, symbol in zip(blocks[1:], symbols[:2], strict=True):
            bucket, step = ((symbol >> 4) ^ (symbol >> 9)) & 15, 1
            while self.get(symbol_map + 16 * bucket, "Q")[0] != 0xFFFFFFFFFFFFF000:
                bucket = (bucket + step) & 15
                step += 1
            self.put(symbol_map + 16 * bucket, "2Q", symbol, block)
        table, registry, subtables = self.reserve(0xE8), self.reserve(0x60), self.reserve(0x90)
        self.put(function + 0x3A8, "Q", registry)
        put_address_tree(self, registry, ((BASE, table),), stride=0x30)
        put_address_tree(self, subtables, ((index * width, symbols[0]) for index in split), stride=0x30)
        self.put(table + 0x30, "Q", BASE)
        self.put(table + 0x70, "Q", width)
        self.put(table + 0xB8, "Q", subtables)
        self.put(table + 0xE0, "Q", 71)
        if alternate:
            alternate_data = self.reserve(8 * alternate)
            self.put(table + 0xA0, "2Q", alternate_data, alternate_data + 8 * alternate)
        storage = 0
        if slots:
            labels, storage = self.reserve(8 * len(slots)), self.reserve(16 * len(slots))
            self.put(labels, f"{len(slots)}Q", *(symbols[key - 1] for key in slots))
            self.put(table + 0x88, "2Q", labels, labels + 8 * len(slots))
            self.put(table + 0xC8, "3Q", storage, storage + 16 * len(slots) * existing, storage + 16 * len(slots))
            if existing:
                for index in range(len(slots)):
                    self.put(storage + 16 * index, "2Q", 81 + index, 93 + index)
        if offset is not None:
            code, operands = self.reserve(32), self.reserve(48)
            self.put(code, "IIQQII", 0x7A7, 0, 0, operands, 3, 3)
            self.put(operands, "B7xQB7xQB7xQ", REGISTER, 0x33, MARKER, 0, IMMEDIATE, (3 << 56) | (BASE + offset))
            self.put(source, "3Q", code, code + 32, code + 32)
        for pointer, value in ((MODE, stats[0]), (JUMP_TABLES, stats[1]), (FIX_BLOCK_COUNTS, 1),
                               (ENTRY_FLOOR, 0), (INFER_FALL_THROUGHS, 0)):
            self.put(pointer, "B", value)
        self.call(ENTRY, function)
        assert not self.locked and self.phases == [ENTRY]
        begin, end = self.get(table + 0xC8, "2Q")
        assert begin == storage
        return self.get(table + 0xE0, "Q")[0], [self.get(address, "2Q") for address in range(begin, end, 16)]


def compare(image):
    probe = JumpTableCountProbe(image)
    slots = (1, 2, 1, 3, 2)
    controls = ((slots, ()), (slots, (3,)), ((), ()))
    edges = (((1, 11, 3), (2, 17, 5), (1, 31, 7)), ((1, U64_MAX, 7), (2, 19, U64_MAX)), ((1, 0, 1), (2, 0, 0)))
    totals = dict(cases=0, table_matches=0, table_slots=0, weighted_slots=0)
    digest, witnesses = hashlib.sha256(), []
    for width, (table_slots, split), profile, stats, quality, keep in product(
        (4, 8), controls, edges, ((3, 1), (1, 3), (1, 4), (0xFF, 0xFF)), (0x3F800000, 0x3F000000), (0, 1),
    ):
        for offset in (None, -1, 0, 1, width, width * 2 + 1, width * len(table_slots)):
            actual = probe.attach(offset, width, table_slots, split, profile, stats, quality, keep, len(table_slots))
            total = 71
            length = len(table_slots) * width
            selected = offset is not None and (0 <= offset < length or offset == length == 0) and quality == 0x3F800000
            result = [(81 + index, 93 + index) for index in range(len(table_slots))] if keep else []
            if selected:
                totals["table_matches"] += 1
                total = (total + sum(count for _, count, _ in profile)) & U64_MAX
                if stats[0] == 3 or stats[1] == 4:
                    result = result or [(0, 0)] * len(table_slots)
                    first = offset // width
                    stop = min((key for key in split if key > first), default=len(table_slots))
                    for index in range(first, stop):
                        edge = next((item for item in profile if item[0] == table_slots[index]), None)
                        if edge:
                            miss, count = result[index]
                            result[index] = ((miss + edge[2]) & U64_MAX, (count + edge[1]) & U64_MAX)
                            totals["weighted_slots"] += 1
            assert actual == (total, result), (offset, width, table_slots, split, stats, profile, actual, (total, result))
            totals["cases"] += 1
            totals["table_slots"] += len(result)
            digest.update(json.dumps(actual).encode("ascii"))
            if width == 4 and offset == 1 and profile == edges[0] and selected and table_slots and keep == 0:
                witnesses.append(dict(start=offset, subtable_boundaries=split, mode=stats, accumulated=actual))
    for width in (4, 8):
        # Raw address coverage alone can admit a site while detailed collection is disabled.
        actual = probe.attach(2 * width, width, (1, 2), (), edges[0], (0, 1), 0x3F800000, 0, 5)
        assert actual == (130, [])
    return dict(**totals, extended_coverage_cases=2, output_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    ranges, options = observe(args.dll, image)
    result = dict(dll_sha256=digest, ranges=ranges, options=options, comparison=compare(image),
                  fixtures=["decoded branch and registries", "CFG successor profiles and existing jump-table counters"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
