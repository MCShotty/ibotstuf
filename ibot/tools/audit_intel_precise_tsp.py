"""Replay Intel's precise TSP block ordering through the final block vector."""

import argparse
import hashlib
from itertools import permutations
import json
from pathlib import Path
import random

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R13, UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX,
    UC_X86_REG_RDI, UC_X86_REG_RDX,
)

from ibot.reference.block_order import precise_tsp_order, tsp_edge_weights
from ibot.reference.control_flow import UNKNOWN_COUNT, Block, Edge, EdgeKind, Graph
from .audit_intel_function_data_emission import FunctionDataEmissionProbe
from .audit_intel_icp_profile_attachment import SP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges


ASSIGN_ORDER, ORDER_ASSIGNED = 0x814851, 0x814987
BUILD_WEIGHTS, WEIGHTS_BUILT = 0x814A49, 0x814BD9
SOLVE, FINISHED = 0x814CDC, 0x8150CD
ZERO_MEMORY = 0x172CE00
RANGES = {
    "assign_original_layout_ordinals": (ASSIGN_ORDER, ORDER_ASSIGNED),
    "build_profile_weight_matrix": (BUILD_WEIGHTS, WEIGHTS_BUILT),
    "solve_and_reconstruct_order": (SOLVE, FINISHED),
    "reverse_selected_route": (0x3B74B0, 0x3B757F),
    "compare_bytes": (0x172C660, 0x172C727),
}
DATA = 0x5700000
FUNCTION, ORIGINAL, ORDINALS, OUT_VECTOR, OUT_POINTERS, MATRIX, COUNTS, DP, DP_WORDS = (
    DATA + offset for offset in (0, 0x500, 0x600, 0x700, 0x800, 0x1000, 0x2000, 0x10000, 0x18000)
)
BLOCKS = DATA + 0x4000
MAX_BLOCKS = 10
FRAME = SP + 0xD9


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x814880, "mov", "dword ptr [r13 + 0xa4], ebx"),
        (0x814B93, "cmp", "r9, -1"), (0x814BB6, "mov", "qword ptr [rcx + rdx*8], r9"),
        (0x814CF9, "mov", "qword ptr [rax], 0"), (0x814DD8, "cmovl", "rcx, r8"),
        (0x814DEE, "jle", "0x814dfd"), (0x814FC0, "jle", "0x814fc8"),
        (0x81504B, "call", "0x3b74b0"), (0x81508D, "jb", "0x8150c4"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, synthetic_inputs=["physical basic block order, successors and profile words",
                                                 "allocated matrix and subset rows", "runtime zero and fill"])


class PreciseTSPProbe(FunctionDataEmissionProbe):
    code_ranges = {**FunctionDataEmissionProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(DATA, 0x40000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(ZERO_MEMORY, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.fill, begin=ZERO_MEMORY, end=ZERO_MEMORY)

    def fill(self, uc, address, size, data):
        target, value, length = (uc.reg_read(register) for register in
                                 (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert value == 0 and length <= 8 * MAX_BLOCKS
        uc.mem_write(target, bytes(length))
        uc.reg_write(UC_X86_REG_RAX, target)

    def run_span(self, entry, exit_address, registers=()):
        super().run_span(entry, exit_address, (*registers, (UC_X86_REG_RBP, FRAME)), instruction_limit=700_000)

    def order(self, graph):
        count = len(graph.blocks)
        assert 1 <= count <= MAX_BLOCKS
        addresses = {block.label: BLOCKS + 0x100 * i for i, block in enumerate(graph.blocks)}
        self.put(ORIGINAL, f"{count}Q", *addresses.values())
        self.put(FUNCTION + 0x410, "QI", ORIGINAL, count)
        self.put(FRAME - 0x41, "Q", FUNCTION)
        self.put(FRAME - 0x49, "Q", ORDINALS)
        self.put(FRAME - 0x71, "Q", ORDINALS + 8 * count)
        self.run_span(ASSIGN_ORDER, ORDER_ASSIGNED,
                      ((UC_X86_REG_RDI, count), (UC_X86_REG_R15, ORIGINAL), (UC_X86_REG_RDX, ORDINALS),
                       (UC_X86_REG_RAX, ORDINALS), (UC_X86_REG_R9, ORDINALS + count * 8)))
        assert self.get(ORDINALS, f"{count}Q") == tuple(addresses.values())
        for i, block in enumerate(graph.blocks):
            address = addresses[block.label]
            assert self.get(address + 0xA4, "I") == (i,)
            targets, profiles = COUNTS + i * 0x200, COUNTS + i * 0x200 + 0x80
            self.put(address + 0x28, "QI", targets, len(block.successors))
            self.put(address + 0x38, "Q", profiles)
            for j, edge in enumerate(block.successors):
                self.put(targets + 8 * j, "Q", addresses[edge.target])
                self.put(profiles + 16 * j, "2Q", UNKNOWN_COUNT if edge.samples is None else edge.samples,
                         UNKNOWN_COUNT if edge.misses is None else edge.misses)
            row = MATRIX + 0x100 + count * 8 * i
            self.put(MATRIX + 24 * i, "3Q", row, row, row + count * 8)
            self.machine.mem_write(row, b"\xee" * (count * 8))
        self.put(SP + 0x58, "Q", MATRIX)
        self.run_span(BUILD_WEIGHTS, WEIGHTS_BUILT, ((UC_X86_REG_R13, FUNCTION), (UC_X86_REG_RDI, count)))
        matrix = [list(self.get(MATRIX + 0x100 + count * 8 * i, f"{count}Q")) for i in range(count)]
        assert matrix == tsp_edge_weights(graph)

        states = 1 << count
        self.machine.mem_write(DP_WORDS, b"\xff" * (states * count * 8))
        for mask in range(states):
            row = DP_WORDS + mask * count * 8
            self.put(DP + 24 * mask, "3Q", row, row + count * 8, row + count * 8)
        self.put(FRAME - 0x69, "Q", DP)
        self.put(FRAME - 0x39, "Q", OUT_VECTOR)
        self.put(SP + 0x50, "Q", states)
        self.put(OUT_VECTOR, "QII", OUT_POINTERS, 0, count)
        self.run_span(SOLVE, FINISHED, ((UC_X86_REG_RDI, count), (UC_X86_REG_RAX, DP)))
        assert self.get(OUT_VECTOR + 8, "I") == (count,)
        labels = {address: label for label, address in addresses.items()}
        return tuple(labels[address] for address in self.get(OUT_POINTERS, f"{count}Q"))


def graph_from_edges(rows):
    labels = [100 + 3 * i for i in range(len(rows))]
    blocks = tuple(Block(label=labels[i], successors=tuple(Edge(labels[target], EdgeKind.TAKEN, count, 91)
                                                           for target, count in edges))
                   for i, edges in enumerate(rows))
    return Graph(entry=labels[0], blocks=blocks)


def cases():
    yield graph_from_edges(((),))
    yield graph_from_edges((((1, 8), (2, 8)), ((2, 5), (3, 9)), ((1, 5), (3, 9)), ()))
    yield graph_from_edges((((1, 100), (1, 1), (2, 3), (2, None)), (), ()))
    yield graph_from_edges((((1, 1 << 34), (2, 4)), ((2, 100),), ()))
    yield graph_from_edges((((1, 1 << 63), (2, 8)), ((2, 10),), ()))
    rng = random.Random(6251)
    for count in range(2, MAX_BLOCKS + 1):
        for _ in range(14):
            yield graph_from_edges(tuple(
                tuple((target, rng.choice((0, 1, 10, 11, None, UNKNOWN_COUNT)))
                      for target in range(count) if source != target and rng.randrange(3))
                for source in range(count)
            ))


def compare(image):
    probe = PreciseTSPProbe(image)
    checked = exhaustive = 0
    for graph in cases():
        expected = precise_tsp_order(graph)
        actual = probe.order(graph)
        assert actual == expected, (graph, actual, expected)
        if checked == 1:
            assert actual == (100, 106, 103, 109)
        weights = tsp_edge_weights(graph)
        count = len(weights)
        if count <= 7 and all(value < (1 << 40) for row in weights for value in row):
            indices = {block.label: i for i, block in enumerate(graph.blocks)}
            fitted = [indices[label] for label in actual]
            result = sum(weights[source][target] for source, target in zip(fitted, fitted[1:]))
            optimum = max(sum(weights[source][target] for source, target in zip((0, *route), route))
                          for route in permutations(range(1, count)))
            assert result == optimum
            exhaustive += 1
        checked += 1
    return dict(cases=checked, exhaustive_optimum_checks=exhaustive, tie_break_example=[0, 2, 1, 3])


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
