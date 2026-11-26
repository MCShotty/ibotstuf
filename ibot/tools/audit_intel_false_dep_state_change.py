"""Replay the dependency state comparison that controls native worklist propagation."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.false_dependencies import DependencyDefinition, DependencyState, false_dependency_states_equal
from .audit_intel_false_dep_admission import EMPTY_KEY
from .audit_intel_false_dep_predecessor_merge import ARENA, BLOCKS, CODE, MergePredecessorProbe
from .audit_intel_icp_index_vector import HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import map_ranges


COMPARE = 0x3703C0
LEFT, RIGHT = ARENA + 0x1500, ARENA + 0x1600
TOMBSTONE = EMPTY_KEY - 0x1000
RANGES = {
    "compare_dependency_states": (COMPARE, 0x370657),
    "compare_link_sets": (0x36F5E0, 0x36F6FD),
    "test_incoming_and_outgoing_state_changes": (0x371B48, 0x371B72),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x3703DC, "add", "rdx, 8"), (0x3703E4, "call", "0x370510"), (0x3703F4, "lea", "rbp, [rbx + 0x20]"),
        (0x370494, "cmp", "qword ptr [rsi + 8], rax"), (0x37049E, "cmp", "qword ptr [rsi + 0x10], rax"),
        (0x3704AC, "call", "0x36f5e0"), (0x3704BD, "call", "0x36f5e0"), (0x36F69B, "call", "0x379a30"),
        (0x371B50, "call", "0x3703c0"), (0x371B57, "je", "0x371bf2"),
        (0x371B65, "call", "0x3703c0"), (0x371B6C, "je", "0x371bf2"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, synthetic_inputs=["two decoded dependency states", "different storage orders and tombstones"])


class StateChangeProbe(MergePredecessorProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def mark_deleted(self, header, row_size, fmt, empty, deleted):
        table, _, _, capacity = self.get(header, "Q3I")
        row = next(table + i * row_size for i in range(capacity) if self.get(table + i * row_size, fmt) == empty)
        self.put(row, fmt, *deleted)
        self.put(header + 0xC, "I", 1)

    def equal(self, left, right, capacities, tombstones):
        self.heap_cursor, self.allocations = HEAP, {}
        self.seed_state(LEFT, left, capacity=capacities[0])
        self.seed_state(RIGHT, right, capacity=capacities[1])
        if tombstones:
            registers = self.resources(RIGHT, stack=False)
            stack = self.resources(RIGHT, stack=True)
            self.mark_deleted(RIGHT + 8, 72, "H", (0xFFFF,), (0xFFFE,))
            self.mark_deleted(RIGHT + 0x20, 72, "i", (0x7FFFFFFF,), (-0x80000000,))
            for row in (*registers.values(), *stack.values()):
                for offset in (0x18, 0x30):
                    if self.get(row + offset + 0x10, "I")[0]:
                        self.mark_deleted(row + offset, 16, "2Q", (EMPTY_KEY, EMPTY_KEY), (TOMBSTONE, TOMBSTONE))
        allocations = self.allocations.copy()
        before = {address: bytes(self.machine.mem_read(address, size)) for address, size in allocations.items()}
        result = self.call(COMPARE, ((UC_X86_REG_RCX, LEFT), (UC_X86_REG_RDX, RIGHT)), count=10_000) & 0xFF
        assert result in (0, 1) and self.allocations == allocations
        assert all(self.machine.mem_read(address, len(data)) == data for address, data in before.items())
        return bool(result)


def compare(image):
    probe = StateChangeProbe(image)
    digest = hashlib.sha256()
    totals = dict(cases=0, equal=0, different_block_markers=0, different_capacities=0, with_deleted_buckets=0)
    definitions = (
        DependencyDefinition((BLOCKS, CODE), frozenset({(BLOCKS, CODE + 32), (BLOCKS + 0x100, CODE + 32)}),
                             frozenset({(BLOCKS, CODE + 64)})),
        DependencyDefinition((BLOCKS + 0x100, CODE + 0x100), frozenset({(BLOCKS, CODE + 32)}),
                             frozenset({(BLOCKS, CODE + 32), (BLOCKS, CODE + 64)})),
        DependencyDefinition(),
    )
    for left, field in product(definitions, ("registers", "stack")):
        block, instruction = left.position
        variants = (
            left, left._replace(position=(block + 0x80, instruction)), left._replace(position=(block, instruction + 32)),
            left._replace(hot=left.hot ^ {(BLOCKS, CODE + 32)}), left._replace(cold=left.cold ^ {(BLOCKS, CODE + 64)}),
            left._replace(hot=left.cold, cold=left.hot),
            left._replace(hot=frozenset((p + 0x80, i) for p, i in left.hot)),
        )
        other = DependencyDefinition((BLOCKS, CODE + 0x80))
        registers = {51: left if field == "registers" else other, 59: other}
        stack = {-16: left if field == "stack" else other, -8: other}
        base = DependencyState(BLOCKS, registers, stack)
        target = 51 if field == "registers" else -16
        original = getattr(base, field)
        for index, right in enumerate(variants):
            changed = {key: right if key == target else value for key, value in reversed(tuple(original.items()))}
            outcomes = (changed, {**changed, target + 16: changed[target]},
                        {target + 16 if key == target else key: value for key, value in changed.items()})
            for change, marker, capacities, deleted in product(range(len(outcomes)), (BLOCKS, BLOCKS + 0x100),
                                                               ((8, 8), (8, 16), (16, 8)), (False, True)):
                candidate = base._replace(block=marker, **{field: outcomes[change]})
                expected = false_dependency_states_equal(base, candidate)
                actual = probe.equal(base, candidate, capacities, deleted)
                assert actual == expected, (field, left, candidate, capacities, deleted, actual)
                totals["cases"] += 1
                totals["equal"] += actual
                totals["different_block_markers"] += actual and marker != base.block
                totals["different_capacities"] += actual and capacities[0] != capacities[1]
                totals["with_deleted_buckets"] += actual and deleted
                digest.update(json.dumps((field, index, change, marker, capacities, deleted, actual)).encode())
    empty = DependencyState(0, {}, {})
    assert probe.equal(empty, empty._replace(block=BLOCKS), (8, 16), True)
    return dict(**totals, also_compared_empty_maps=True, result_sha256=digest.hexdigest())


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
