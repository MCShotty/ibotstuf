"""Replay Intel's internal ExtTSP graph initialization."""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import random
import struct

import pefile
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.block_order import ExtTSPInputs
from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.ext_tsp import ChainEdge, Jump, SolverGraph, initialize_ext_tsp
from .audit_intel_function_data_emission import FunctionDataEmissionProbe
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva


INITIALIZE = 0x86C0E0
INPUT_RANGES = {
    "solver_input_setup": (0x86AAF0, 0x86AB90),
    "initialize_solver_graph": (INITIALIZE, 0x86CD64),
    "construct_singleton_chain": (0x873960, 0x873A30),
}
SUPPORT = {
    "chain_graph_allocation": (0x86E190, 0x86E7B0),
    "construct_chain_edge": (0x873850, 0x873B00),
    "append_chain_edge": (0x871250, 0x8713D0),
    "node_chain_and_jump_storage": (0x871780, 0x871C20),
    "nested_array_storage": (0x1F5E20, 0x1F6356),
    "release_nested_array": (0x127700, 0x1277E3),
    "release_temporary_array": (0x34CD10, 0x34CD70),
    "move_block_pointer_array": (0x292330, 0x2923CA),
    "move_edge_array": (0x28FB60, 0x28FC00),
    "move_jump_array": (0x72D0D0, 0x72D193),
    "compare_bytes": (0x172C660, 0x172C727),
    "release_range": (0x275A50, 0x275ABC),
}
DATA = 0x5750000
STATE, SIZES, COUNTS, EDGES = (DATA + offset for offset in (0, 0x100, 0x110, 0x120))
NODE_SIZE, JUMP_SIZE, CHAIN_SIZE, EDGE_SIZE = 0x70, 0x28, 0x50, 0x78


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, INPUT_RANGES)
    for address, mnemonic, operands in (
        (0x86AB8B, "call", "0x86c0e0"), (0x86C14E, "cmovb", "r8, r13"), (0x86C166, "cmove", "rcx, r13"),
        (0x86C29D, "inc", "qword ptr [r9 + r15*8]"), (0x86C2A9, "je", "0x86c729"),
        (0x86C472, "je", "0x86c713"), (0x86C6FC, "cmovb", "rax, r12"), (0x86C70B, "cmovb", "rax, r12"),
        (0x86C75D, "seta", "al"), (0x86C84A, "jbe", "0x86c934"), (0x86C9E7, "je", "0x86ca37"),
    ):
        inst = instructions[address]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(address)
    support = {name: dict(start_rva=start, end_rva=end, sha256=hashlib.sha256(read_rva(image, start, end-start)).hexdigest())
               for name, (start, end) in SUPPORT.items()}
    return dict(ranges=ranges, support=support, synthetic_inputs=["input node sizes, counts, and jump triples",
                                                                "runtime memory allocation, zeroing, and movement"])


class ExtTSPGraphProbe(FunctionDataEmissionProbe):
    code_ranges = {**FunctionDataEmissionProbe.code_ranges, **INPUT_RANGES, **SUPPORT}

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(DATA, 0x1000)

    def zero(self, uc, address, size, data):
        destination, fill, length = (uc.reg_read(register) for register in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert fill == 0 and length < 0x8000
        uc.mem_write(destination, bytes(length))
        uc.reg_write(UC_X86_REG_RAX, destination)

    def rows(self, vector, stride):
        start, end, limit = self.get(vector, "3Q")
        assert start <= end <= limit and (end - start) % stride == (limit - start) % stride == 0
        return range(start, end, stride)

    def array(self, vector):
        return tuple(self.get(address, "Q")[0] for address in self.rows(vector, 8))

    def span(self, address, values, stride):
        storage = self.reserve(stride * len(values)) if values else 0
        self.put(address, "2Q", storage, len(values))
        return storage

    def prepare(self, inputs):
        self.cursor, self.allocations = HEAP, {}
        self.machine.mem_write(STATE, bytes(0xB0))
        self.put(STATE, "Q", len(inputs.sizes))
        for address, values in ((SIZES, inputs.sizes), (COUNTS, inputs.counts)):
            storage = self.span(address, values, 8)
            if values:
                self.put(storage, f"{len(values)}Q", *values)
        jumps = self.span(EDGES, inputs.jumps, 24)
        for i, row in enumerate(inputs.jumps):
            self.put(jumps + i * 24, "3Q", *row)

    def graph(self):
        nodes, jumps, chains = (self.rows(STATE + offset, size)
                                for offset, size in ((0x38, NODE_SIZE), (0x50, JUMP_SIZE), (0x68, CHAIN_SIZE)))
        edges = self.rows(STATE + 0x80, EDGE_SIZE)
        assert len(chains) == len(nodes) == self.get(STATE, "Q")[0]
        node_ids = {node: index for index, node in enumerate(nodes)}
        jump_ids = {jump: index for index, jump in enumerate(jumps)}
        chain_ids = {chain: index for index, chain in enumerate(chains)}
        sizes, counts, outgoing, incoming = [], [], [], []
        for node, chain in zip(nodes, chains, strict=True):
            index, position, size, count, owner, address = self.get(node, "6Q")
            assert (index, position, owner, address) == (node_ids[node], 0, chain, 0)
            assert self.get(node + 0x30, "2Q") == (0, 0)
            assert self.get(chain, "Q2dQ") == (index, 0.0, float(count), size)
            assert self.array(chain + 0x20) == (node,)
            sizes.append(size)
            counts.append(count)
            outgoing.append(tuple(jump_ids[pointer] for pointer in self.array(node + 0x40)))
            incoming.append(tuple(jump_ids[pointer] for pointer in self.array(node + 0x58)))
        routes = []
        for jump in jumps:
            source, target, count, conditional = self.get(jump, "3QB")
            assert self.get(jump + 0x20, "Q") == (0,)
            routes.append(Jump(node_ids[source], node_ids[target], count, bool(conditional)))
        topological = []
        for offset in (0x8, 0x20):
            vectors = self.rows(STATE + offset, 24)
            assert len(vectors) == len(nodes)
            topological.append(tuple(self.array(vector) for vector in vectors))
        hot_chains = tuple(chain_ids[pointer] for pointer in self.array(STATE + 0x98))
        adjacency = defaultdict(list)
        chain_edges = []
        for edge in edges:
            source, target = self.get(edge, "2Q")
            adjacency[source].append((target, edge))
            adjacency[target].append((source, edge))
            chain_edges.append(ChainEdge(chain_ids[source], chain_ids[target],
                                         tuple(jump_ids[jump] for jump in self.array(edge + 0x10))))
        for chain in chains:
            assert tuple(self.get(row, "2Q") for row in self.rows(chain + 0x38, 16)) == tuple(adjacency[chain])
        return SolverGraph(tuple(sizes), tuple(counts), *topological, tuple(routes), tuple(outgoing), tuple(incoming),
                           hot_chains, tuple(chain_edges))

    def initialize(self, inputs):
        self.prepare(inputs)
        self.invoke(INITIALIZE, STATE, SIZES, COUNTS, EDGES)
        return self.graph()


def cases():
    yield ExtTSPInputs((), (), ())
    yield ExtTSPInputs((0,), (0,), ((0, 0, 350),))
    yield ExtTSPInputs((0, 10, 30, 40, 50), (0, 2, 50, 1, 60), (
        (2, 1, 2), (1, 1, 9), (1, 2, 7), (1, 2, 22), (2, 3, 0), (1, 0, 0), (4, 3, UNKNOWN_COUNT),
    ))
    yield ExtTSPInputs((0, 0, 0, 0), (0, 0, 0, 0), ((0, 0, 777), (0, 1, 9), (1, 2, 9), (2, 3, 0)))
    rng = random.Random(86_120)
    for nodes in (1, 2, 3, 5, 9, 12, 16, 23):
        for variant in range(20):
            sizes = tuple(rng.choice((0, 1, 2, 8, 32, 645, 1040, 1500)) for _ in range(nodes))
            counts = tuple(rng.choice((0, 0, 0, 1, 6, 10, 999, 1 << 63, UNKNOWN_COUNT)) for _ in sizes)
            edges = tuple((rng.randrange(nodes), rng.randrange(nodes), rng.choice((0, 1, 5, 42, 1 << 63, UNKNOWN_COUNT)))
                          for _ in range(nodes * (variant % 6)))
            yield ExtTSPInputs(sizes, counts, edges)


def compare(image):
    probe = ExtTSPGraphProbe(image)
    totals = dict(cases=0, nodes=0, raw_jumps=0, positive_jumps=0, topological_edges=0,
                  self_jumps_ignored=0, conditional_jumps=0, hot_chains=0, weighted_chain_edges=0)
    for inputs in cases():
        actual, expected = probe.initialize(inputs), initialize_ext_tsp(inputs)
        assert actual == expected, (inputs, actual, expected)
        totals["cases"] += 1
        totals["nodes"] += len(actual.sizes)
        totals["raw_jumps"] += len(inputs.jumps)
        totals["positive_jumps"] += len(actual.jumps)
        totals["topological_edges"] += sum(map(len, actual.successors))
        totals["self_jumps_ignored"] += sum(source == target for source, target, _ in inputs.jumps)
        totals["conditional_jumps"] += sum(jump.conditional for jump in actual.jumps)
        totals["hot_chains"] += len(actual.hot_chains)
        totals["weighted_chain_edges"] += len(actual.chain_edges)
    return totals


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
