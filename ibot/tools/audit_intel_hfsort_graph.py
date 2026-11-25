"""Replay Intel's call graph creation through arc normalization."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import random
import struct

import pefile
from unicorn import UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_XMM3

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_order import CallArc, CallGraph, CallSample, FunctionNode, normalize_call_graph
from .audit_intel_function_data_emission import FunctionDataEmissionProbe
from .audit_intel_icp_call_candidates import ENTRY_SP, HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import map_ranges


CONSTRUCT, ADD_NODE, ADD_ARC, NORMALIZE = 0x365B90, 0x864670, 0x8646E0, 0x8647F0
DATA = 0x5760000
CALL_GRAPH = DATA
NODE_SIZE = 0x40
RANGES = {
    "construct_call_graph": (CONSTRUCT, 0x365D2F),
    "add_function_node": (ADD_NODE, 0x8646DA),
    "insert_or_update_call_arc": (ADD_ARC, NORMALIZE),
    "normalize_arc_weight_and_offset": (NORMALIZE, 0x8649B6),
    "builder_call_arc_transfer": (0x81D62D, 0x81D68D),
    "reorder_pass_normalization": (0x38257F, 0x3825A7),
}
SUPPORT = {
    "hash_and_rehash_call_edges": (0x864300, ADD_NODE),
    "arc_emplacement_and_node_storage": (0x864BD0, 0x8651F0),
    "extend_node_pointer_array": (0x2F2220, 0x2F2430),
    "move_bucket_storage": (0x2B60D0, 0x2B610E),
    "ceil_load_factor": (0x1706EA0, 0x1706F34),
    "release_id_array": (0x342C0, 0x3432A),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x8646B3, "mov", "qword ptr [rdx + 8], r8"), (0x864721, "call", "0x864bd0"),
        (0x864735, "addsd", "xmm0, qword ptr [rcx + 0x20]"), (0x86473A, "mulsd", "xmm6, qword ptr [rsp + 0x90]"),
        (0x86477D, "movsd", "qword ptr [rbp + 0x30], xmm6"), (0x864796, "mov", "qword ptr [rdx], rbx"),
        (0x8647C5, "mov", "qword ptr [rdx], rdi"), (0x864947, "divsd", "xmm0, xmm1"),
        (0x86494B, "movsd", "qword ptr [rcx + 0x28], xmm0"), (0x864957, "divsd", "xmm0, xmm2"),
        (0x81D688, "call", "0x8646e0"), (0x38257F, "call", "0x81d070"), (0x3825A2, "call", "0x8647f0"),
    ):
        inst = instructions[address]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(address)
    support = {name: dict(start_rva=start, end_rva=end, sha256=hashlib.sha256(read_rva(image, start, end-start)).hexdigest())
               for name, (start, end) in SUPPORT.items()}
    return dict(ranges=ranges, support=support, synthetic_inputs=["function sizes and sample counts",
                                                                 "call edges and original callsite offsets",
                                                                 "runtime memory allocation and copying"])


class HFSortGraphProbe(FunctionDataEmissionProbe):
    code_ranges = {**FunctionDataEmissionProbe.code_ranges, **RANGES, **SUPPORT}

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(DATA, 0x1000)
        map_ranges(self.machine, image, ((0x1753EF8, 0x1753F04),), UC_PROT_READ)

    def rows(self, vector, stride):
        start, end, limit = self.get(vector, "3Q")
        assert start <= end <= limit and (end - start) % stride == (limit - start) % stride == 0
        return range(start, end, stride)

    def ordinals(self, vector):
        return tuple(self.get(address, "Q")[0] for address in self.rows(vector, 8))

    def build(self, nodes, calls):
        self.cursor, self.allocations = HEAP, {}
        assert self.invoke(CONSTRUCT, CALL_GRAPH) == CALL_GRAPH
        for index, (size, samples) in enumerate(nodes):
            assert self.invoke(ADD_NODE, CALL_GRAPH, size, samples) == index
        arcs = {}
        for caller, callee, weight, offset in calls:
            self.put(ENTRY_SP + 0x28, "d", offset)
            self.machine.reg_write(UC_X86_REG_XMM3, int.from_bytes(struct.pack("<d", weight), "little"))
            address = self.invoke(ADD_ARC, CALL_GRAPH, caller, callee)
            assert address and address == arcs.setdefault((caller, callee), address)
            assert self.get(address, "2Q") == (caller, callee)
            assert self.get(address + 0x18, "d") == (0.0,)
        self.invoke(NORMALIZE, CALL_GRAPH)
        head, size = self.get(CALL_GRAPH + 0x20, "2Q")
        assert len(arcs) == size
        pointers, current = [], self.get(head, "Q")[0]
        while current != head:
            assert len(pointers) < size
            pointers.append(current + 0x10)
            current = self.get(current, "Q")[0]
        assert set(pointers) == set(arcs.values())
        addresses = self.rows(CALL_GRAPH, NODE_SIZE)
        assert len(addresses) == len(nodes)
        return CallGraph(tuple(FunctionNode(*self.get(node, "I4xQ")) for node in addresses),
                         tuple(CallArc(*self.get(address, "2Q3d")) for address in arcs.values()),
                         tuple(self.ordinals(node + 0x10) for node in addresses),
                         tuple(self.ordinals(node + 0x28) for node in addresses))


def cases():
    yield (), ()
    yield (FunctionNode(24, 0), FunctionNode(32, 9), FunctionNode(12, 10)), (
        CallSample(0, 1, 4, 2), CallSample(1, 0, 2, 4), CallSample(0, 1, 9, 17), CallSample(1, 1, 0, 8),
        CallSample(2, 0, 0, 10), CallSample(2, 2, 2, 10), CallSample(2, 1, 18, 10), CallSample(0, 1, 0.5, 24),
    )
    sized = tuple(FunctionNode(64, 20 + index) for index in range(13))
    yield sized, tuple(CallSample(i, j, i + j + 0.5, 8 + i + j) for i in range(13) for j in range(13))
    rng = random.Random(82_171)
    for length in (1, 2, 3, 8, 17, 24, 33):
        for variant in range(16):
            nodes = tuple(FunctionNode(rng.choice((1, 10, 12, 96, 1320, 1 << 20)),
                                       rng.choice((0, 1, 9, 71, 1024, 1 << 63, UNKNOWN_COUNT))) for _ in range(length))
            calls = []
            for _ in range(2 * length * (variant % 5)):
                caller, callee = rng.randrange(length), rng.randrange(length)
                weight = rng.choice((0, 0.25, 1, 8, 90, 1 << 53, 1 << 63, UNKNOWN_COUNT))
                calls.append(CallSample(caller, callee, weight, rng.randrange(nodes[caller].size + 1)))
            yield nodes, tuple(calls)


def compare(image):
    probe = HFSortGraphProbe(image)
    totals = dict(graphs=0, nodes=0, raw_calls=0, arcs=0, repeated_calls=0, self_calls=0, nan_probabilities=0,
                  infinite_probabilities=0, finite_probabilities_above_one=0, rehashed_graphs=0, largest_bucket_count=0)
    for nodes, calls in cases():
        actual, expected = probe.build(nodes, calls), normalize_call_graph(nodes, calls)
        assert (actual.nodes, actual.predecessors, actual.successors) == (expected.nodes, expected.predecessors, expected.successors)
        for observed, modeled in zip(actual.arcs, expected.arcs, strict=True):
            assert observed[:2] == modeled[:2]
            for value, expected_value in zip(observed[2:], modeled[2:], strict=True):
                if math.isnan(expected_value):
                    assert math.isnan(value), (observed, modeled)
                else:
                    assert struct.pack("<d", value) == struct.pack("<d", expected_value), (observed, modeled)
        buckets, = probe.get(CALL_GRAPH + 0x50, "Q")
        totals["graphs"] += 1
        totals["nodes"] += len(nodes)
        totals["raw_calls"] += len(calls)
        totals["arcs"] += len(actual.arcs)
        totals["repeated_calls"] += len(calls) - len(actual.arcs)
        totals["self_calls"] += sum(caller == callee for caller, callee, _, _ in calls)
        totals["nan_probabilities"] += sum(math.isnan(arc.probability) for arc in actual.arcs)
        totals["infinite_probabilities"] += sum(math.isinf(arc.probability) for arc in actual.arcs)
        totals["finite_probabilities_above_one"] += sum(1 < arc.probability < math.inf for arc in actual.arcs)
        totals["rehashed_graphs"] += buckets > 8
        totals["largest_bucket_count"] = max(buckets, totals["largest_bucket_count"])
    return totals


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
