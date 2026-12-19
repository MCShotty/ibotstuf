"""Replay Intel's Pettis–Hansen clustering through the function writer."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from random import Random

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R13, UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RSI

from ibot.reference.function_order import (
    MAX_CLUSTER_SIZE, CallSample, FunctionNode, PettisHansenLayout, PettisHansenSelection, ProfiledFunction,
    assign_function_indices, function_emission_order, pettis_hansen_layout,
)
from .audit_intel_cdsort_handoff import GraphFunctionOrderProbe
from .audit_intel_function_emission_order import ORIGINAL_BASE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import map_ranges


MODE = 5
START, INITIALIZED, SCAN, SELECTED, ORIENTED = 0x8693E0, 0x8697A5, 0x8697C0, 0x8697F9, 0x869F10
RANGES = {
    "dispatch_to_pettis_hansen": (0x382D38, 0x382D4E),
    "handoff_function_clusters_to_assignment": (0x382732, 0x38274F),
    "seed_select_and_join_function_clusters": (START, 0x86A390),
    "score_original_calls_at_function_cluster_ends": (0x86A390, 0x86A516),
    "rehash_cluster_pairs": (0x86A520, 0x86A6C8),
    "insert_edge_under_ordered_cluster_pair": (0x86A6D0, 0x86A966),
    "append_clear_or_reverse_cluster_members": (0x865380, 0x865450),
}
SUPPORT = ((0x273FC0, 0x27402B), (0x275A50, 0x275ABC), (0x283AD0, 0x283D2B), (0x2AF150, 0x2AF1A5),
           (0x384A70, 0x384BBC), (0x3B74B0, 0x3B7580), (0x86A970, 0x86AAAD), (0x172C660, 0x172C727))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert instructions[0x86989C].operands[1].imm == MAX_CLUSTER_SIZE
    for site, mnemonic, operands in (
        (0x382D44, "call", hex(START)), (0x869617, "cmp", "qword ptr [r8 + 8], 0"),
        (0x869780, "call", "0x86a6d0"), (0x8697EA, "cmova", "rbx, rcx"),
        (0x8698C5, "call", "0x86a390"), (0x869E0F, "call", "0x86a6d0"),
        (0x869F1B, "call", "0x865380"), (0x86A1A2, "call", "0x8667a0"),
    ):
        instruction = instructions[site]
        assert (instruction.mnemonic, instruction.op_str) == (mnemonic, operands), (hex(site), instruction.op_str)
    return dict(ranges=ranges, max_cluster_size=MAX_CLUSTER_SIZE,
                support_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                for start, end in SUPPORT},
                components=["function-order-options.json", "hfsort-graph.json", "function-emission-order.json"],
                synthetic_inputs=["original function counts, sizes and call samples", "runtime allocation and copying"],
                comparison_scope="Native clustered-edge hash link order is supplied to the reference for equal-weight ties.")


class NativePettisHansen:
    def install_pettis_hansen(self, image):
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for site, observation in ((INITIALIZED, self.record_owners), (SCAN, self.record_edges),
                                  (SELECTED, self.record_selection), (ORIENTED, self.record_orientation)):
            self.machine.hook_add(UC_HOOK_CODE, observation, begin=site, end=site)

    def record_owners(self, uc, address, size, data):
        owners, = self.get(uc.reg_read(UC_X86_REG_RBP) - 0x70, "Q")
        self.slot_ids = {pointer: i for i, pointer in enumerate(self.get(owners, f"{self.node_count}Q")) if pointer}

    def edge(self, record):
        first, second, weight = self.get(record + 0x10, "2Qd")
        return self.slot_ids[first], self.slot_ids[second], weight

    def record_edges(self, uc, address, size, data):
        head, count = self.get(uc.reg_read(UC_X86_REG_RBP) - 0x18, "2Q")
        row, = self.get(head, "Q")
        edges = []
        for _ in range(count):
            assert row != head
            edges.append(self.edge(row))
            row, = self.get(row, "Q")
        assert row == head
        self.candidates.append(tuple(edges))

    def record_selection(self, uc, address, size, data):
        self.selections.append(PettisHansenSelection(*self.edge(uc.reg_read(UC_X86_REG_RBX)), None))

    def record_orientation(self, uc, address, size, data):
        first, second = (uc.reg_read(reg) for reg in (UC_X86_REG_RSI, UC_X86_REG_R13))
        selection = self.selections[-1]
        assert (self.slot_ids[first], self.slot_ids[second]) == selection[:2]
        self.selections[-1] = selection._replace(oriented=(self.ordinals(first + 8), self.ordinals(second + 8)))


class PettisHansenProbe(NativePettisHansen, GraphFunctionOrderProbe):
    instruction_limit = 3_000_000

    def __init__(self, image):
        super().__init__(image)
        self.install_pettis_hansen(image)

    def pettis_hansen(self, rows, keys):
        self.candidates, self.selections = [], []
        records, placement, clusters = self.place_graph(rows, keys, MODE)
        return records, placement, PettisHansenLayout(tuple(self.candidates), tuple(self.selections), clusters)


def cases():
    yield (), ()
    yield (FunctionNode(12, 0), FunctionNode(0, 4), FunctionNode(64, 16)), (
        CallSample(0, 1, 100, 0), CallSample(1, 1, 20, 0), CallSample(1, 2, 0, 0),
    )
    limit = MAX_CLUSTER_SIZE
    yield (FunctionNode(limit - 1, 12), FunctionNode(1, 20), FunctionNode(1, 4)), (
        CallSample(1, 0, 90, 0), CallSample(0, 1, 10, 0), CallSample(2, 0, 40, 0), CallSample(2, 1, 25, 0),
    )
    yield (FunctionNode(0xFFFFFFFF, 75), FunctionNode(33, 20)), (CallSample(0, 1, 9, 0),)
    yield tuple(FunctionNode(32, 8) for _ in range(43)), ()
    for left, right in ((0, 2), (0, 3), (1, 2), (1, 3)):
        nodes = tuple(FunctionNode(8 + i, 15 + i) for i in range(4))
        yield nodes, (CallSample(0, 1, 140, 0), CallSample(2, 3, 130, 0), CallSample(left, right, 25, 0))
    rng = Random(0x8693E0)
    for count in (4, 9, 15, 27, 39):
        for variant in range(9):
            nodes = tuple(FunctionNode(rng.choice((0, 8, 16, limit // 3, limit // 2)), rng.choice((0, 1, 11, 75, 104)))
                          for _ in range(count))
            calls = tuple(CallSample(i, rng.randrange(count), rng.choice((0, 4, 8, 10, 16)), 0)
                          for i in range(count) for _ in range(variant))
            yield nodes, calls


def compare(image):
    probe = PettisHansenProbe(image)
    rng = Random(0x382D38)
    totals, examples = Counter(), []
    digest = hashlib.sha256()
    for nodes, calls in cases():
        graph = probe.build(nodes, calls)
        addresses = [ORIGINAL_BASE + 0x2000 + 0x80 * i for i in range(len(nodes) + 4)]
        rng.shuffle(addresses)
        rows = tuple(ProfiledFunction(address, None, rng.choice((0, None, 92)), rng.choice((0.5, 1.0, 1.0)))
                     for address in addresses)
        keys = tuple(addresses[:len(nodes)])
        records, placement, native = probe.pettis_hansen(rows, keys)
        expected = pettis_hansen_layout(graph, (tuple(edge[:2] for edge in stage) for stage in native.candidates))
        assert native == expected, (nodes, native, expected)
        assert placement == assign_function_indices(graph, expected.clusters, keys, rows)
        emitted = probe.emit(records, (), True)
        assert emitted == function_emission_order(placement.indices, ())
        totals.update(graphs=1, sampled_functions=len(probe.slot_ids), candidate_scans=len(native.candidates),
                      candidate_edges=sum(map(len, native.candidates)),
                      equal_weight_choices=sum(sum(weight == selected.weight for _, _, weight in edges) > 1
                                               for edges, selected in zip(native.candidates, native.selections, strict=True)),
                      accepted_merges=sum(row.oriented is not None for row in native.selections),
                      size_guard_declines=sum(row.oriented is None for row in native.selections),
                      clusters_at_limit=sum(cluster.size == MAX_CLUSTER_SIZE for cluster in native.clusters),
                      writer_records=len(emitted.emitted))
        if len(nodes) == 4 and len(calls) == 3:
            examples.append(dict(calls=calls, orientations=native.selections, clusters=[c.functions for c in native.clusters]))
        digest.update(repr((native, placement, emitted)).encode("ascii"))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), examples=examples)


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
    args.out.write_text(json.dumps(dict(sha256=digest, **observe(args.dll, image), comparison=compare(image)), indent=2) + "\n")


if __name__ == "__main__":
    main()
