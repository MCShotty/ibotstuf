"""Replay the construction of candidate dependency cycles in Intel's original DLL."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX

from ibot.reference.false_dependencies import DependencyDefinition, DependencyState, DependencyUse, false_dependency_components
from .audit_intel_false_dep_admission import EMPTY_KEY
from .audit_intel_false_dep_chain_score import ChainScoreProbe, chain_operations
from .audit_intel_false_dep_instruction_index import ANCHOR
from .audit_intel_false_dep_resource_writes import ANALYSIS, STACK_ANALYSIS
from .audit_intel_false_dep_stack_flow import BlockSpec, block_pointer, instruction_pointer
from .audit_intel_false_dep_stack_offsets import STATE
from .audit_intel_icp_index_vector import HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


PREPARE = 0x375610
PLAN = 0x56E0000
RANGES = {
    "prepare_dependency_components": (PREPARE, 0x375E0E),
    "walk_forward_and_save_finish_order": (0x375040, 0x375461),
    "walk_reverse_and_collect_component": (0x375470, 0x37560F),
    "lookup_register_definition": (0x379380, 0x379440),
    "lookup_reverse_edges": (0x379970, 0x379A30),
    "reverse_edges_for_writer": (0x374880, 0x374973),
    "grow_reverse_edge_map": (0x3749B0, 0x374C4C),
    "advance_owned_block": (0x36F5A0, 0x36F5E0),
    "advance_normalized_register": (0x36C620, 0x36C65C),
    "cut_edge_iterator": (0x378EF0, 0x378F90),
    "stack_edge_is_cut": (0x374EE0, 0x374F40),
    "grow_component_vector": (0x379650, 0x3797E0),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site in (0x375084, 0x3758FD, 0x375B87):
        assert rip_target(instructions[site], 1) == ANCHOR
    for site, mnemonic, operands in (
        (0x375697, "cmp", "qword ptr [r15 + 0x98], 0"), (0x37588C, "mov", "dword ptr [rbp - 0x18], 0"),
        (0x3759D8, "call", "0x379ba0"), (0x375BAA, "call", "0x36b350"), (0x375C44, "call", "0x375040"),
        (0x375C94, "call", "0x36aed0"), (0x375D64, "call", "0x375470"), (0x375D69, "cmp", "dword ptr [rsp + 0x58], 1"),
        (0x3752C7, "call", "0x375040"), (0x3753D8, "call", "0x375040"), (0x3755D4, "call", "0x375470"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, synthetic_inputs=["decoded profiled blocks and ownership", "incoming definitions", "stack references",
                                                 "simulated edge cuts", "runtime allocation and byte copy"])


class ChainComponentsProbe(ChainScoreProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(PLAN, 0x1000, UC_PROT_READ | UC_PROT_WRITE)

    def components(self, graph, rows, counts, incoming, refs, cuts):
        self.heap_cursor, self.allocations = HEAP, {}
        self.machine.mem_write(PLAN, bytes(0x200))
        self.put(PLAN, "3Q", STATE, STACK_ANALYSIS, ANALYSIS)
        self.put(PLAN + 0x18, "Q2I", PLAN + 0x28, 0, 8)
        self.put(PLAN + 0xF0, "Q2I", PLAN + 0x100, 0, 4)
        self.write_graph(graph, rows, None)
        for block, count in counts.items():
            self.put(block + 0x98, "Q", count)
        self.seed_instructions(0x48, incoming)
        self.seed_stack_references(refs)
        self.seed_cuts(PLAN + 0xD8, cuts)
        self.call(PREPARE, ((UC_X86_REG_RCX, PLAN),), count=2_000_000)
        rows, count, deleted, capacity = self.get(PLAN + 0xC0, "Q3I")
        reverse = {}
        for index in range(capacity):
            row = rows + index * 40
            writer = self.get(row, "2Q")
            if writer[0] != EMPTY_KEY:
                reverse[writer] = self.read_position_set(row + 0x10)
        assert len(reverse) == count and deleted == 0
        start, length, capacity = self.get(PLAN + 0xF0, "Q2I")
        assert length <= capacity and self.get(PLAN + 0x20, "I") == (0,)
        groups = tuple(frozenset(self.read_position_set(start + 24 * i)) for i in range(length))
        assert all(len(group) > 1 for group in groups)
        return reverse, groups, self.owned_block_order()


def compare(image):
    probe = ChainComponentsProbe(image)
    digest = hashlib.sha256()
    totals = Counter(cases=0, groups=0, members=0, reverse_edges=0, growth_cases=0, cold_cases=0, cut_cases=0)
    rows, reads = chain_operations(probe)
    rax, rdx, zmm2 = (probe.names.index(n) for n in ("RAX", "RDX", "ZMM2"))
    ax, dx, vec, slot = (0, rax), (0, rdx), (0, zmm2), (1, -8)
    long_graph = ("ax",) * 12
    fixtures = (
        (("nop", "ax", "nop"), ({}, {ax: -1}, {})),
        (("ax", "dx", "both"), ({ax: 1}, {dx: 0}, {ax: -1, vec: -2})),
        (("ax", "load", "store", "ax", "both", "nop"),
         ({ax: 1}, {slot: 3}, {slot: 0, ax: 3}, {ax: 0}, {ax: 0, vec: 3}, {})),
        (("ax", "dx", "ax", "load", "ax", "nop", "both", "ax", "store", "ax", "ax", "load"),
         ({ax: 1}, {dx: 0}, {ax: 6}, {slot: 4}, {ax: 3}, {}, {ax: 7, vec: 3}, {ax: 6}, {ax: 8, slot: 1},
          {ax: 10}, {ax: 9}, {slot: 11})),
        (long_graph, tuple({ax: (i + 1) % 12} for i in range(12))),
        (long_graph, tuple({ax: i ^ 1} for i in range(12))),
    )
    for index, (names, definitions) in enumerate(fixtures):
        positions = tuple((block_pointer(i // 3), instruction_pointer(i // 3, i % 3)) for i in range(len(names)))
        refs = {pos[1]: (-8, name == "store") for pos, name in zip(positions, names, strict=True) if name in ("load", "store")}
        uses = {pos[1]: DependencyUse(pos, reads.get(name, ()), -8 if name == "load" else None)
                for pos, name in zip(positions, names, strict=True)}
        states = {}
        for pos, edges in zip(positions, definitions, strict=True):
            registers, stack = {}, {}
            for (kind, resource), target in edges.items():
                writer = positions[target] if target >= 0 else ((0, ANCHOR) if target == -1 else (0, 0))
                (stack if kind else registers)[resource] = DependencyDefinition(writer)
            states[pos[1]] = DependencyState(0, registers, stack)
        cut_sets = (set(), {(positions[0], ax)}, {(positions[-1], slot)},
                    {(pos, resource) for pos, edges in zip(positions, definitions, strict=True) for resource in edges})
        for has_cold, unowned, missing_state, cuts in product((False, True), (False, True), (False, True), cut_sets):
            graph = tuple(BlockSpec(names[i:i + 3], owned=not unowned or i != 0) for i in range(0, len(names), 3))
            counts = {block_pointer(i): 0 if has_cold and i == 1 else 100 + i for i in range(len(graph))}
            incoming = {address: state for address, state in states.items() if not missing_state or address != positions[1][1]}
            reverse, groups, order = probe.components(graph, rows, counts, incoming, refs, cuts)
            assert set(order) == {block_pointer(i) for i, item in enumerate(graph) if item.owned}
            roots = (pos for block in order if counts[block] for pos in positions if pos[0] == block)
            expected_reverse, expected_groups = false_dependency_components(roots, uses, incoming, cuts, anchor=ANCHOR)
            assert (reverse, groups) == (expected_reverse, expected_groups), (index, has_cold, unowned, missing_state, cuts,
                                                                             reverse, groups, expected_reverse, expected_groups)
            totals["cases"] += 1
            totals["groups"] += len(groups)
            totals["members"] += sum(map(len, groups))
            totals["reverse_edges"] += sum(map(len, reverse.values()))
            totals["growth_cases"] += len(groups) > 4
            totals["cold_cases"] += has_cold
            totals["cut_cases"] += bool(cuts)
            digest.update(json.dumps((index, has_cold, unowned, missing_state, sorted(cuts),
                                      [(key, sorted(edges)) for key, edges in sorted(reverse.items())],
                                      [sorted(group) for group in groups])).encode())
    assert totals["growth_cases"]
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
