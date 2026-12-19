"""Replay the complete region scorer for selected dependency resources and simulated cuts."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.dependency_resource_order import dependency_resource_buckets
from ibot.reference.false_dependencies import DependencyDefinition, DependencyState, DependencyUse, score_false_dependency_region
from .audit_intel_false_dep_chain_components import ChainComponentsProbe
from .audit_intel_false_dep_chain_score import EVAL, chain_operations
from .audit_intel_false_dep_chain_uses import CHAIN, READER
from .audit_intel_false_dep_instruction_index import ANCHOR
from .audit_intel_false_dep_stack_flow import LIMIT, BlockSpec, block_pointer, instruction_pointer
from .audit_intel_false_dep_stack_offsets import STATE
from .audit_intel_icp_index_vector import HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


EVALUATE, INSERT_USE, DESTROY = 0x375F40, 0x373AA0, 0x376870
RANGES = {
    "evaluate_region_dependency_cycles": (EVALUATE, 0x3764B8),
    "initial_resource_map_iterator": (0x374810, 0x374875),
    "advance_cut_iterator": (0x375E80, EVALUATE),
    "destroy_components": (0x375E10, 0x375E74),
    "init_reverse_edges": (0x374CF0, 0x374D2E),
    "init_cut_edges": (0x3482D0, 0x34830E),
    "destroy_reverse_edges": (0x374C50, 0x374CEB),
    "destroy_score_state": (DESTROY, 0x3768D1),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x3760BE, "call", "0x374f40"), (0x3760EC, "call", "0x375610"), (0x376114, "call", "0x372190"),
        (0x3761A3, "call", "0x379380"), (0x3761D1, "call", "0x3792d0"), (0x37622B, "mov", "dword ptr [rbp - 0x28], 1"),
        (0x376314, "call", "0x3764c0"), (0x37631B, "je", "0x376489"), (0x3763D0, "call", "0x375e10"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, synthetic_inputs=["decoded profiled graph and incoming definitions", "selected resource keys and reader positions",
                                                 "stack references and edge cuts", "runtime allocation and byte copy"])


class RegionScoreProbe(ChainComponentsProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(STATE + 0x90, "Q", CHAIN)

    def seed_cycle_reads(self, resources, reader):
        self.put(READER, "2Q", *reader)
        for kind, resource in resources:
            key = kind | ((resource & 0xFFFFFFFF) << 32)
            self.call(INSERT_USE, ((UC_X86_REG_RCX, CHAIN), (UC_X86_REG_RDX, key), (UC_X86_REG_R8, READER)), count=50_000)
        reads = self.chain_results(1)[2]
        assert reads == {resource: {reader} for resource in resources}
        predicted_order = tuple(key for key in dependency_resource_buckets(resources) if key is not None)
        assert tuple(reads) == predicted_order
        return predicted_order

    def evaluate(self, graph, rows, counts, incoming, resources, reader, refs, cuts, budget, iterations):
        self.heap_cursor, self.allocations = HEAP, {}
        self.initialize_chain(budget)
        resource_order = self.seed_cycle_reads(resources, reader)
        self.machine.mem_write(EVAL, bytes(0xD0))
        self.put(EVAL, "Q2I", EVAL + 0x10, 0, 8)
        self.put(EVAL + 0xA8, "QI", STATE, iterations)
        self.write_graph(graph, rows, None)
        for block, count in counts.items():
            self.put(block + 0x98, "Q", count)
        self.seed_instructions(0x48, incoming)
        self.seed_stack_references(refs)
        self.seed_cuts(EVAL + 0xB8, cuts)
        storage = self.allocations.copy()
        result = self.call(EVALUATE, ((UC_X86_REG_RCX, EVAL),), count=3_000_000) & 0xFF
        assert result in (0, 1)
        start, length, capacity = self.get(EVAL, "Q2I")
        path = tuple(self.get(start + 16 * i, "2Q") for i in range(length))
        assert length <= capacity and self.read_position_set(EVAL + 0x90) == set(path)
        iterations, = self.get(EVAL + 0xB0, "I")
        self.call(DESTROY, ((UC_X86_REG_RCX, EVAL),), count=30_000)
        cut_storage, = self.get(EVAL + 0xB8, "Q")
        assert self.allocations == {address: size for address, size in storage.items() if address != cut_storage}
        return (bool(result), iterations, path), resource_order, self.owned_block_order()


def compare(image):
    probe = RegionScoreProbe(image)
    rows, reads = chain_operations(probe)
    rax, rdx, zmm2 = (probe.names.index(n) for n in ("RAX", "RDX", "ZMM2"))
    ax, dx, vec, slot = (0, rax), (0, rdx), (0, zmm2), (1, -8)
    fixtures = (
        (("nop", "ax", "dx", "load", "ax", "ax", "both", "ax", "ax"),
         ({ax: 1, dx: 6, slot: 3, vec: -1}, {ax: 2}, {dx: 1}, {slot: 4}, {ax: 5}, {ax: 3}, {ax: 7, vec: 8}, {ax: 6}, {ax: 6})),
        (("nop", "both", "ax", "ax", "load", "nop"),
         ({ax: 1, dx: 1, slot: 4, vec: -2}, {ax: 1, vec: 2}, {ax: 1}, {ax: 4}, {slot: 3}, {})),
        (("nop",) + ("ax",) * 11,
         ({ax: 1, dx: 9, slot: -1, vec: 0}, *({ax: 1 if i == 11 else i + 1} for i in range(1, 12)))),
    )
    totals = Counter(cases=0, completed=0, with_path=0, cut_cases=0, nonempty_partial=0, maximum_length=0, visits=0)
    digest = hashlib.sha256()
    for number, (names, definitions) in enumerate(fixtures):
        graph = tuple(BlockSpec(names[i:i + 3]) for i in range(0, len(names), 3))
        positions = tuple((block_pointer(i // 3), instruction_pointer(i // 3, i % 3)) for i in range(len(names)))
        entry = positions[0][1]
        refs = {pos[1]: (-8, False) for pos, name in zip(positions, names, strict=True) if name == "load"}
        uses = {pos[1]: DependencyUse(pos, reads.get(name, ()), -8 if name == "load" else None)
                for pos, name in zip(positions, names, strict=True)}
        incoming = {}
        for pos, edges in zip(positions, definitions, strict=True):
            registers, stack = {}, {}
            for (kind, resource), target in edges.items():
                writer = positions[target] if target >= 0 else ((0, ANCHOR) if target == -1 else (0, 0))
                (stack if kind else registers)[resource] = DependencyDefinition(writer)
            incoming[pos[1]] = DependencyState(0, registers, stack)
        cut_sets = (set(), {(positions[1], ax)}, {(positions[3], slot)}, {(positions[1], ax), (positions[1], vec)})
        for resources, cuts, cold, (start, budget) in product(((), (ax,), (slot,), (ax, dx, vec, slot)), cut_sets, (False, True),
                                                              ((0, 0), (0, 2), (0, 3), (0, 7), (2, 10), (0, 65_536))):
            counts = {block_pointer(i): 0 if cold and i == 1 else 40 + i for i in range(len(graph))}
            actual, resource_order, block_order = probe.evaluate(graph, rows, counts, incoming, resources, positions[-1], refs, cuts,
                                                                 budget, start)
            roots = (pos for block in block_order if counts[block] for pos in positions if pos[0] == block)
            expected = score_false_dependency_region(entry, resource_order, roots, uses, incoming, cuts, anchor=ANCHOR,
                                                      max_iterations=budget, iterations=start)
            assert actual == expected, (number, resources, cuts, cold, start, budget, resource_order, actual, expected)
            complete, iterations, path = actual
            totals["cases"] += 1
            totals["completed"] += complete
            totals["with_path"] += bool(path)
            totals["cut_cases"] += bool(cuts)
            totals["nonempty_partial"] += not complete and bool(path)
            totals["maximum_length"] = max(totals["maximum_length"], len(path))
            totals["visits"] += iterations - start
            digest.update(json.dumps((number, resource_order, sorted(cuts), cold, start, budget, complete, iterations, path)).encode())
    assert totals["maximum_length"] > 8 and totals["nonempty_partial"]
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
