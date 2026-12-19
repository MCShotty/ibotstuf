"""Replay Intel's HFSort clustering on native normalized call graphs."""

import argparse
import hashlib
from itertools import chain
import json
import math
from pathlib import Path
import random
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RAX,
    UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX,
)

from ibot.reference.function_order import (
    MAX_CLUSTER_SIZE, MAX_DENSITY_DEGRADATION, MIN_CALL_PROBABILITY, CallSample, FunctionCluster, FunctionMerge,
    FunctionNode, HFSortLayout, hfsort_layout,
)
from .audit_intel_hfsort_graph import CALL_GRAPH, DATA, HFSortGraphProbe, cases as graph_cases
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


CLUSTER, RANKED, MERGE = 0x865550, 0x865965, 0x865B58
ZERO_MEMORY = 0x172CE00
RESULT = DATA + 0x200
RANGES = {
    "hfsort_dispatch": (0x382721, 0x38274F),
    "hfsort_clusterization": (CLUSTER, 0x86600A),
    "cluster_density_comparator": (0x865540, 0x86554E),
    "sort_cluster_partitions": (0x8667A0, 0x866A22),
    "sort_function_ordinals": (0x866B50, 0x866E51),
}
SUPPORT = {
    "cluster_and_sort_helpers": (0x865450, 0x86A650),
    "append_cluster_member_range": (0x35FBC0, 0x35FE1F),
    "grow_output_cluster_storage": (0x3855E0, 0x3857BF),
    "move_cluster_entries": (0x385EA0, 0x385F30),
    "mark_output_cluster_seen": (0x305610, 0x3058B4),
    "rehash_seen_clusters": (0x2F7B70, 0x2F7D80),
    "grow_seen_cluster_buckets": (0x2F1070, 0x2F113C),
    "free_bucket_storage": (0x282760, 0x2827B5),
}
CONSTANTS = ((0x1B6E6E0, 0x1B6E6E8), (0x1D9F190, 0x1D9F198))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x38272D, "call", "0x865550"), (0x865794, "cmp", "qword ptr [rcx + rdx + 8], 0"),
        (0x865960, "call", "0x866b50"), (0x865A80, "jbe", "0x865a8c"), (0x865AAA, "ja", "0x865c0e"),
        (0x865ADC, "ja", "0x865c0e"), (0x865B52, "ja", "0x865c0e"), (0x865B77, "mov", "qword ptr [rsi + rax*8], rbx"),
        (0x865EAF, "call", "0x8667a0"), (0x86554A, "seta", "al"),
        (0x866C66, "imul", "rax, qword ptr [rdx + r13 + 8]"), (0x866C75, "jbe", "0x866dd0"),
    ):
        inst = instructions[address]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(address)
    assert instructions[0x865AD6].operands[1].imm == MAX_CLUSTER_SIZE
    assert struct.unpack("<d", read_rva(image, rip_target(instructions[0x86598A], 1), 8)) == (MIN_CALL_PROBABILITY,)
    assert struct.unpack("<d", read_rva(image, rip_target(instructions[0x86599C], 1), 8)) == (MAX_DENSITY_DEGRADATION,)
    support = {name: dict(start_rva=start, end_rva=end, sha256=hashlib.sha256(read_rva(image, start, end-start)).hexdigest())
               for name, (start, end) in SUPPORT.items()}
    return dict(ranges=ranges, support=support, min_probability=MIN_CALL_PROBABILITY, max_cluster_size=MAX_CLUSTER_SIZE,
                max_density_degradation=MAX_DENSITY_DEGRADATION,
                synthetic_inputs=["function sizes and profile records", "runtime allocation, zeroing, and copying"])


class HFSortLayoutProbe(HFSortGraphProbe):
    code_ranges = {**HFSortGraphProbe.code_ranges, **RANGES, **SUPPORT}

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, CONSTANTS, UC_PROT_READ)
        self.machine.mem_write(ZERO_MEMORY, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.zero, begin=ZERO_MEMORY, end=ZERO_MEMORY)
        self.machine.hook_add(UC_HOOK_CODE, self.record_rank, begin=RANKED, end=RANKED)
        self.machine.hook_add(UC_HOOK_CODE, self.record_merge, begin=MERGE, end=MERGE)

    def zero(self, uc, address, size, data):
        destination, fill, length = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert fill == 0 and length < 0x8000
        uc.mem_write(destination, bytes(length))
        uc.reg_write(UC_X86_REG_RAX, destination)

    def record_rank(self, uc, address, size, data):
        assert self.rank is None
        begin, end = (uc.reg_read(reg) for reg in (UC_X86_REG_R13, UC_X86_REG_R12))
        self.rank = tuple(self.get(row, "Q")[0] for row in range(begin, end, 8))

    def record_merge(self, uc, address, size, data):
        caller, callee, pred, cluster = (uc.reg_read(reg) for reg in
                                         (UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RBX, UC_X86_REG_RDI))
        self.merges.append(FunctionMerge(caller, callee, self.ordinals(pred + 8), self.ordinals(cluster + 8)))

    def cluster(self):
        self.rank, self.merges = None, []
        previous = set(self.allocations)
        assert self.invoke(CLUSTER, RESULT, CALL_GRAPH) == RESULT
        assert self.rank is not None
        clusters = []
        start, _, limit = self.get(RESULT, "3Q")
        allocation = {self.get(start - 8, "Q")[0] if limit - start >= 0x1000 else start}
        for cluster in self.rows(RESULT, 64):
            assert self.get(cluster, "I") == (0xFFFFFFFF,)
            samples, size, density, frozen = self.get(cluster + 0x20, "QI4xdB")
            clusters.append(FunctionCluster(self.ordinals(cluster + 8), samples, size, density, bool(frozen)))
            allocation.add(self.get(cluster + 8, "Q")[0])
        assert previous <= set(self.allocations) and set(self.allocations) - previous == allocation - {0}
        return HFSortLayout(self.rank, tuple(self.merges), tuple(clusters))


def boundary_cases():
    nodes = (FunctionNode(20, 10), FunctionNode(20, 10))
    yield "below_probability", nodes, (CallSample(0, 1, 10 * math.nextafter(0.1, 0), 0),), (), ((0,), (1,))
    yield "at_probability", nodes, (CallSample(0, 1, 1, 0),), ((0, 1),), ((0, 1),)
    calls = (CallSample(0, 1, 8, 0),)
    half = MAX_CLUSTER_SIZE // 2
    yield "at_size_limit", (FunctionNode(half, 10), FunctionNode(half, 10)), calls, ((0, 1),), ((0, 1),)
    yield "above_size_limit", (FunctionNode(half, 10), FunctionNode(half + 1, 10)), calls, (), ((0,), (1,))
    yield "at_density_limit", (FunctionNode(1, 80), FunctionNode(8, 10)), calls, ((0, 1),), ((0, 1),)
    yield "above_density_limit", (FunctionNode(1, 80), FunctionNode(9, 10)), calls, (), ((0,), (1,))
    yield "frozen_zero_size_caller", (FunctionNode(0, 80), FunctionNode(9, 10)), calls, (), ((0,), (1,))
    nodes = (FunctionNode(20, 10), FunctionNode(20, 10), FunctionNode(20, 10))
    calls = (CallSample(2, 0, 2, 12), CallSample(1, 0, 2, 2))
    yield "tied_predecessors", nodes, calls, ((2, 0),), ((1,), (2, 0))
    nodes = (FunctionNode(20, 0), *nodes[1:])
    calls = (CallSample(0, 2, 5, 12), CallSample(1, 2, 4, 2))
    yield "strongest_predecessor_cold", nodes, calls, (), ((1,), (2,))


def sort_cases():
    rng = random.Random(1996)
    for count in (31, 32, 33, 40, 41, 42, 47, 64, 99, 127):
        for variant in range(8):
            levels = tuple((index % 3) + 1 if variant == 0 else rng.randrange(1, 8) for index in range(count))
            sizes = tuple(rng.randrange(1, 20) for _ in levels)
            nodes = tuple(FunctionNode(size, size * level) for size, level in zip(sizes, levels, strict=True))
            calls = () if variant < 4 else tuple(
                CallSample(rng.randrange(count), rng.randrange(count), rng.randrange(1, 12), 0) for _ in range(count)
            )
            yield nodes, calls


def compare(image):
    probe = HFSortLayoutProbe(image)
    totals = dict(graphs=0, ranked_functions=0, clusters=0, merges=0, ranking_partition_cases=0,
                  cluster_partition_cases=0, ranking_ties_reordered=0)

    def check(nodes, calls):
        graph = probe.build(nodes, calls)
        actual, expected = probe.cluster(), hfsort_layout(graph)
        assert actual == expected, (nodes, calls, actual, expected)
        assert sorted(node for cluster in actual.clusters for node in cluster.functions) == [
            i for i, node in enumerate(nodes) if node.samples
        ]
        totals["graphs"] += 1
        totals["ranked_functions"] += len(actual.processing_order)
        totals["clusters"] += len(actual.clusters)
        totals["merges"] += len(actual.merges)
        totals["ranking_partition_cases"] += len(actual.processing_order) > 32
        totals["cluster_partition_cases"] += len(actual.clusters) > 32
        totals["ranking_ties_reordered"] += any(left > right and nodes[left].samples * nodes[right].size ==
                                                 nodes[right].samples * nodes[left].size
                                                 for left, right in zip(actual.processing_order, actual.processing_order[1:]))
        return actual

    for nodes, calls in chain(graph_cases(), sort_cases()):
        check(nodes, calls)
    boundaries = {}
    for name, nodes, calls, merges, clusters in boundary_cases():
        actual = check(nodes, calls)
        assert tuple((merge.caller, merge.callee) for merge in actual.merges) == merges, (name, actual)
        assert tuple(cluster.functions for cluster in actual.clusters) == clusters, (name, actual)
        boundaries[name] = dict(processing_order=actual.processing_order, merges=actual.merges, clusters=[
            dict(cluster._asdict(), density=cluster.density.hex()) for cluster in actual.clusters
        ])
    return dict(**totals, boundary_cases=boundaries)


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
