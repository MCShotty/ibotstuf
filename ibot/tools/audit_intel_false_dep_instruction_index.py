"""Replay Intel's instruction ordinal map before chain scoring."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX

from ibot.reference.false_dependencies import false_dependency_instruction_ordinals
from .audit_intel_false_dep_admission import FREE
from .audit_intel_false_dep_callee_admission import EMPTY_KEYS
from .audit_intel_icp_index_vector import HEAP, IndexVectorProbe
from .audit_intel_mispredict_region_entry import RANGES as MAP_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


INDEX, ANCHOR = 0x36DB70, 0x215B9C0
ARENA = 0x5580000
STATE, REGION, BLOCK_VECTOR, CALLEE_MAP, FUNCTIONS, BLOCK_HEADERS, CODE = (
    ARENA + offset for offset in (0, 0x300, 0x400, 0x500, 0x1000, 0x3000, 0x4000)
)
RANGES = {
    "index_region_and_callee_instructions": (INDEX, 0x36DEA1),
    "insert_anchor_ordinal": (0x36BB10, 0x36BC49),
    "find_instruction_ordinal": MAP_RANGES["probe_bool_map_bucket"],
    "grow_instruction_map": (0x2B4C80, 0x2B4E54),
}
BLOCK_LENGTHS = (0, 1, 2, 3, 7, 13, 20, 44)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x36DB9A], 1) == ANCHOR
    for site, mnemonic, operands in (
        (0x36DB90, "mov", "dword ptr [rbp - 0x28], 1"), (0x36DBB0, "call", "0x36bb10"),
        (0x36DBB8, "mov", "r12d, 2"), (0x36DC13, "call", "0x2800a0"),
        (0x36DC1A, "jne", "0x36dcb4"), (0x36DCAC, "mov", "dword ptr [rdx + 8], r12d"),
        (0x36DCB4, "inc", "r12d"), (0x36DCD1, "mov", "rbx, qword ptr [rbp + 0x40]"),
        (0x36DD09, "je", "0x36dd13"), (0x36DD11, "jne", "0x36dd1c"),
        (0x36DD83, "call", "0x2800a0"), (0x36DD8A, "jne", "0x36de28"),
        (0x36DE20, "mov", "dword ptr [rdx + 8], r12d"), (0x36DE28, "inc", "r12d"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, anchor=ANCHOR, synthetic_inputs=["ordered region blocks and admitted callee records",
                                                              "decoded instruction storage and runtime allocation"])


class InstructionIndexProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x9000, UC_PROT_READ | UC_PROT_WRITE)
        for address, callback in ((0x281280, self.allocate), (FREE, self.release)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        self.put(STATE, "Q", REGION)
        for index, length in enumerate(BLOCK_LENGTHS):
            begin = CODE + 0x600 * index
            self.put(self.block(index), "2Q", begin, begin + length * 32)
            for row in range(length):
                self.put(begin + row * 32, "I", 3 if row % 2 else 0xB04)

    @staticmethod
    def block(index):
        return BLOCK_HEADERS + index * 0x100

    def collect(self, region, callees, initially_allocated):
        self.heap_cursor, self.allocations = HEAP, {}
        self.put(REGION + 0x20, "2Q", BLOCK_VECTOR, BLOCK_VECTOR + 8 * len(region))
        for position, index in enumerate(region):
            self.put(BLOCK_VECTOR + 8 * position, "Q", self.block(index))
        for slot in range(8):
            self.put(CALLEE_MAP + 72 * slot, "Q", EMPTY_KEYS[slot % 2])
        for index, (slot, layout) in enumerate(callees):
            callee = FUNCTIONS + 0x600 * index
            headers = callee + 0x500
            self.put(CALLEE_MAP + 72 * slot, "Q", callee)
            self.put(callee + 0x3E0, "Q2I", headers, len(layout), len(layout))
            for position, block in enumerate(layout):
                self.put(headers + 8 * position, "Q", self.block(block))
        self.put(STATE + 0x38, "Q3I", CALLEE_MAP, len(callees), 0, 8)
        count = 64 if initially_allocated else 0
        table = self.reserve(16 * count) if count else 0
        for index in range(count):
            self.put(table + 16 * index, "Q", EMPTY_KEYS[0])
        self.put(STATE + 0x68, "Q3I", table, 0, 0, count)
        self.call(INDEX, ((UC_X86_REG_RCX, STATE),), count=120_000)
        table, size, deleted, capacity = self.get(STATE + 0x68, "Q3I")
        assert deleted == 0 and self.allocations == {table: 16 * capacity}
        rows = (self.get(table + 16 * slot, "QI") for slot in range(capacity))
        entries = {key: ordinal for key, ordinal in rows if key not in EMPTY_KEYS}
        assert len(entries) == size
        return entries, capacity


def compare(image):
    probe = InstructionIndexProbe(image)
    digest = hashlib.sha256()
    totals = dict(cases=0, indexed_instructions=0, duplicate_visits=0, grown_tables=0)

    def blocks(layout):
        return tuple(tuple(CODE + 0x600 * index + 32 * offset for offset in range(BLOCK_LENGTHS[index]))
                     for index in layout)

    for region, callees, allocated in product(
        ((), (0,), (1, 3, 5), (3, 5, 2, 3), (7, 4, 6), (6, 4, 7)),
        ((), ((4, ()),), ((1, (2, 0)), (5, (1, 5))), ((6, (0, 2, 3)), (3, (4, 1)), (1, (5, 6)))),
        (False, True),
    ):
        region_keys = blocks(region)
        callee_keys = tuple(blocks(layout) for _, layout in sorted(callees))
        expected = false_dependency_instruction_ordinals(ANCHOR, region_keys, callee_keys)
        actual, capacity = probe.collect(region, callees, allocated)
        assert actual == expected, (region, callees, allocated, actual, expected)
        assert capacity == (128 if len(expected) >= 48 else 64), (len(expected), capacity)
        visited = sum(map(len, region_keys)) + sum(sum(map(len, block_keys)) for block_keys in callee_keys)
        totals["cases"] += 1
        totals["indexed_instructions"] += len(actual) - 1
        totals["duplicate_visits"] += visited - (len(actual) - 1)
        totals["grown_tables"] += capacity > 64
        digest.update(json.dumps((region, callees, allocated, sorted(actual.items()), capacity)).encode())
    return dict(**totals, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
