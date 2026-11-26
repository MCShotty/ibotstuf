"""Replay Intel's merge of dependency definitions across predecessor paths."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9

from ibot.reference.false_dependencies import (
    DependencyDefinition, DependencyPredecessor, DependencyState, merge_false_dependency_predecessors,
)
from .audit_intel_false_dep_admission import EMPTY_KEY
from .audit_intel_false_dep_callee_admission import RANGES as PAIR_RANGES
from .audit_intel_false_dep_instruction_index import ANCHOR
from .audit_intel_false_dep_resource_writes import ResourceWriteProbe
from .audit_intel_icp_index_vector import HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


MERGE, INITIAL_BLOCK = 0x372670, 0x215B9E0
ARENA = 0x5680000
ANALYSIS, OUTPUT, PREDECESSORS, ROWS, BLOCKS, CODE, INITIAL = (
    ARENA + offset for offset in (0, 0x100, 0x200, 0x300, 0x800, 0xC00, 0x1000)
)
RANGES = {
    "merge_predecessor_definitions": (MERGE, 0x37347F),
    "get_predecessor_snapshot": (0x373A50, 0x373A5C),
    "advance_register_entry": (0x373A60, 0x373A9F),
    "clone_dependency_state": (0x3700A0, 0x370319),
    "iterate_and_insert_dependency_link": (0x36B2A0, 0x36B3E3),
    "advance_dependency_link": (0x36C200, 0x36C290),
    "iterate_register_entries": (0x36F700, 0x36F7F0),
    "begin_stack_entries": (0x36FBC0, 0x36FC20),
    **{name: PAIR_RANGES[name] for name in ("copy_return_map", "find_return_instruction", "insert_return_instruction", "grow_return_map")},
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x37332D], 1) == INITIAL_BLOCK
    assert rip_target(instructions[0x373355], 1) == ANCHOR
    for site, mnemonic, operands in (
        (0x3726A8, "cmp", "r11, 1"), (0x3726CE, "call", "0x3700a0"),
        (0x372756, "mov", "edx, dword ptr [rcx + 0x98]"), (0x372761, "cmovb", "eax, edi"),
        (0x372792, "cmovne", "r9d, edi"), (0x3727B8, "cmp", "qword ptr [rcx + 0x98], 0"),
        (0x372827, "lea", "rcx, [r15 + 0x30]"), (0x372BFF, "mov", "qword ptr [r15], rcx"),
        (0x372C60, "movups", "xmmword ptr [r15 + 8], xmm0"), (0x372FD5, "lea", "rcx, [r15 + 0x18]"),
        (0x37336C, "mov", "qword ptr [rax + 0x10], r12"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, initial_block_pointer=INITIAL_BLOCK, anchor=ANCHOR,
                synthetic_inputs=["profiled predecessor blocks and their dependency states", "base dependency state", "runtime allocation"])


class MergePredecessorProbe(ResourceWriteProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(INITIAL_BLOCK, "Q", INITIAL)

    def seed_table(self, header, size, key_format, empty, contents, hash_key, *, capacity=8):
        table = self.reserve(size * capacity)
        rows = tuple(table + index * size for index in range(capacity))
        for row in rows:
            self.put(row, key_format, *empty)
        result = {}
        for values in contents:
            index, step = hash_key(values) & (capacity - 1), 1
            while self.get(rows[index], key_format) != empty:
                index = (index + step) & (capacity - 1)
                step += 1
            self.put(rows[index], key_format, *values)
            result[values] = rows[index]
        self.put(header, "Q3I", table, len(result), 0, capacity)
        return result

    def seed_state(self, address, state, *, capacity=8):
        self.put(address, "Q", state.block)
        for offset, fmt, empty, multiplier, resources in (
            (8, "H", (0xFFFF,), 37, state.registers), (0x20, "i", (0x7FFFFFFF,), 37, state.stack),
        ):
            rows = self.seed_table(address + offset, 72, fmt, empty, ((key,) for key in resources),
                                   lambda key: key[0] * multiplier, capacity=capacity)
            for (key,), row in rows.items():
                definition = resources[key]
                self.put(row + 8, "2Q", *definition.position)
                for position, links in ((0x18, definition.hot), (0x30, definition.cold)):
                    if links:
                        self.seed_table(row + position, 16, "2Q", (EMPTY_KEY, EMPTY_KEY), sorted(links),
                                        lambda pair: (pair[1] ^ (pair[1] >> 5)) >> 4, capacity=capacity)

    def state(self, address):
        rows = tuple(self.resources(address, stack=stack) for stack in (False, True))
        definitions = tuple({key: DependencyDefinition(position, frozenset(hot), frozenset(cold))
                             for key, (position, hot, cold) in self.snapshot(table).items()} for table in rows)
        return DependencyState(self.get(address, "Q")[0], *definitions)

    def merge(self, base, predecessors, entry):
        self.heap_cursor, self.allocations = HEAP, {}
        self.seed_state(ANALYSIS + 0x10, base)
        self.put(PREDECESSORS, "3Q", ROWS, len(predecessors), len(predecessors))
        for index, item in enumerate(predecessors):
            address = ROWS + index * 72
            self.seed_state(address, item.state)
            self.put(item.block + 8, "Q", CODE + 0x100 * index + 64)
            self.put(item.block + 0x98, "Q", item.count)
            self.put(address + 0x38, "2Q", item.block, CODE + 0x100 * index + (32 if item.at_block_end else 0))
        result = self.call(MERGE, ((UC_X86_REG_RCX, ANALYSIS), (UC_X86_REG_RDX, OUTPUT),
                                  (UC_X86_REG_R8, PREDECESSORS), (UC_X86_REG_R9, int(entry))), count=250_000)
        assert result == OUTPUT
        assert self.state(ANALYSIS + 0x10) == base
        assert all(self.state(ROWS + index * 72) == item.state for index, item in enumerate(predecessors))
        return self.state(OUTPUT)


def compare(image):
    probe = MergePredecessorProbe(image)
    digest = hashlib.sha256()
    totals = dict(cases=0, single_predecessor_copies=0, entry_cases=0, empty_predecessors=0, hot_links=0, cold_links=0)
    seed = DependencyDefinition()
    base = DependencyState(0, {51: seed, 248: seed}, {-16: seed, -8: seed})
    profiles = ((), (0,), (9,), (0, 0), (1, 1), (1, 2), (2, 1), (0, 5, 0), (5, 0, 5),
                (1 << 32, 0), ((1 << 32) + 1, 2), (2, (1 << 32) + 1), (1 << 32, 2 << 32))
    order = (51, 248, -16, -8)
    for counts, entry, ends, with_links, missing in product(profiles, (False, True), (False, True), (False, True), (False, True)):
        predecessors = []
        for index, count in enumerate(counts):
            block = BLOCKS + index * 0x100
            start = CODE + index * 0x100
            definitions = []
            for i, key in enumerate(order):
                position = (0, 0) if missing and (index + i) % 2 else (block, start + 0x280 + i * 32)
                hot = frozenset({(block, start + i * 32), (BLOCKS, CODE + 0x880)}) if with_links else frozenset()
                cold = frozenset({(block, start + 0x100 + i * 32)}) if with_links else frozenset()
                definitions.append((key, DependencyDefinition(position, hot, cold)))
            state = DependencyState(BLOCKS + 0x400 + index * 8, dict(definitions[:2]), dict(definitions[2:]))
            predecessors.append(DependencyPredecessor(count, block, ends, state))
        expected = merge_false_dependency_predecessors(base, predecessors, entry=entry, initial_block=INITIAL, anchor=ANCHOR)
        actual = probe.merge(base, predecessors, entry)
        assert actual == expected, (counts, entry, ends, with_links, missing, actual, expected)
        totals["cases"] += 1
        totals["single_predecessor_copies"] += len(counts) == 1 and not entry
        totals["entry_cases"] += entry
        totals["empty_predecessors"] += not counts
        digest.update(json.dumps((counts, entry, ends, with_links, missing, actual.block)).encode())
        for resources in (actual.registers, actual.stack):
            for key, definition in sorted(resources.items()):
                totals["hot_links"] += len(definition.hot)
                totals["cold_links"] += len(definition.cold)
                digest.update(json.dumps((key, definition.position, sorted(definition.hot), sorted(definition.cold))).encode())
    return dict(**totals, result_sha256=digest.hexdigest())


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
