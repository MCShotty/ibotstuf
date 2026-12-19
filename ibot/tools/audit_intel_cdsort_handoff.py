"""Replay Intel's graph projection into CDSort and the permutation handoff to the writer."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from random import Random

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R12, UC_X86_REG_R14, UC_X86_REG_RAX, UC_X86_REG_RBP,
    UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP,
)

from ibot.reference.function_order import (
    CDSortInputs, CallSample, FunctionCluster, FunctionNode, FunctionPlacement, ProfiledFunction,
    assign_function_indices, cdsort_inputs, function_emission_order,
)
from .audit_intel_function_emission_order import ORIGINAL_BASE
from .audit_intel_function_order_options import FunctionOrderOptionsProbe
from .audit_intel_hfsort_graph import CALL_GRAPH
from .audit_intel_hfsort_placement import APPLIED, CONTEXT, FUNCTION_POINTERS, INVALID_INDEX, PASS
from .audit_intel_icp_profile_attachment import SP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import map_ranges


CDSORT_MODE, DISPATCH = 4, 0x3825B5
CDSORT, SOLVER = 0x38274F, 0x86B0F0
RANGES = {
    "project_call_graph_and_install_solver_order": (CDSORT, 0x382D38),
    "raise_node_counts_to_incoming_call_totals": (0x8649C0, 0x864BC2),
    "wrap_solver_order_as_one_function_cluster": (0x865150, 0x86537F),
    "restore_context_for_function_assignment": (0x383D19, 0x383D1D),
}
SUPPORT = ((0xA0CC0, 0xA0E7B), (0x280B60, 0x280D16), (0x282760, 0x2827B5), (0x35FB20, 0x35FB75), (0x3852B0, 0x38532E))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x38275B, "call", "0x8649c0"), (0x382898, "movsd", "xmm0, qword ptr [rax + 0x20]"),
        (0x382903, "movsd", "xmm0, qword ptr [rbx + 0x30]"), (0x382B68, "call", hex(SOLVER)),
        (0x382C0D, "call", "0x865150"), (0x864B46, "add", "r11, rax"),
        (0x864B68, "jae", "0x864b6f"), (0x864B6A, "mov", "qword ptr [r14 + rdx + 8], r11"),
    ):
        instruction = instructions[site]
        assert (instruction.mnemonic, instruction.op_str) == (mnemonic, operands), (hex(site), instruction.op_str)
    return dict(ranges=ranges, support_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                              for start, end in SUPPORT},
                components=["function-order-options.json", "hfsort-graph.json", "function-emission-order.json"],
                synthetic_inputs=["function counts, sizes and original callsite samples", "supplied CDSort return permutations",
                                  "decoded function records, warning stream and runtime allocation"])


class GraphFunctionOrderProbe(FunctionOrderOptionsProbe):
    instruction_limit = 1_000_000

    def place_graph(self, rows, node_addresses, requested_mode):
        self.node_count, self.observed = len(node_addresses), None
        functions = self.seed_functions(rows)
        self.machine.mem_write(PASS + 0x10, bytes(self.machine.mem_read(CALL_GRAPH, 0x98)))
        self.put(PASS + 0xA8, "Q", FUNCTION_POINTERS)
        if node_addresses:
            self.put(FUNCTION_POINTERS, f"{len(node_addresses)}Q", *(functions[address] for address in node_addresses))
        self.put(CONTEXT + 0x424, "B", 0)
        mode, _ = self.normalize_mode(requested_mode)
        stack = SP - 0x1400
        frame = stack + 0x100
        self.put(frame + 0x30, "Q", PASS)
        self.put(frame - 0x70, "Q", CONTEXT)
        baseline = self.allocations.copy()
        self.run_span(DISPATCH, APPLIED, ((UC_X86_REG_RSP, stack), (UC_X86_REG_RBP, frame), (UC_X86_REG_RAX, mode),
                                        (UC_X86_REG_RBX, CONTEXT + 0xB0), (UC_X86_REG_R12, PASS), (UC_X86_REG_R14, CONTEXT)),
                      instruction_limit=self.instruction_limit)
        assert self.get(CONTEXT + 0x424, "B") == (1,) and self.observed is not None
        output = frame - 0x68
        storage = {self.get(output, "Q")[0]}
        clusters = []
        for cluster in self.rows(output, 0x40):
            storage.add(self.get(cluster + 8, "Q")[0])
            samples, size, density, frozen = self.get(cluster + 0x20, "QI4xdB")
            clusters.append(FunctionCluster(self.ordinals(cluster + 8), samples, size, density, bool(frozen)))
        assert {pointer: size for pointer, size in self.allocations.items() if pointer not in storage} == baseline
        indices = {name: self.get(ptr + 0x290, "I")[0] for name, ptr in functions.items()}
        placement = FunctionPlacement({name: None if index == INVALID_INDEX else index for name, index in indices.items()},
                                      *self.observed)
        return functions, placement, tuple(clusters)


class CDSortHandoff:
    def install_cdsort_handoff(self, image, *, stub_solver):
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT, (SOLVER, SOLVER + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1754148, 0x1754150),), UC_PROT_READ, reuse_pages=True)
        if stub_solver:
            self.machine.mem_write(SOLVER, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.solve, begin=SOLVER, end=SOLVER)

    def array(self, reference, stride, fmt):
        start, count = self.get(reference, "2Q")
        return tuple(self.get(start + stride * index, fmt) for index in range(count))

    def record_inputs(self, uc):
        assert self.solver_input is None
        sizes, counts, calls, stack = (uc.reg_read(register) for register in
                                      (UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RSP))
        offsets, = self.get(stack + 0x28, "Q")
        self.solver_input = CDSortInputs(tuple(row[0] for row in self.array(sizes, 8, "Q")),
                                         tuple(row[0] for row in self.array(counts, 8, "Q")),
                                         self.array(calls, 24, "3Q"),
                                         tuple(row[0] for row in self.array(offsets, 8, "Q")))


class CDSortHandoffProbe(CDSortHandoff, GraphFunctionOrderProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_cdsort_handoff(image, stub_solver=True)

    def solve(self, uc, address, size, data):
        self.record_inputs(uc)
        result = uc.reg_read(UC_X86_REG_RCX)
        order = self.order
        pointer = self.reserve(8 * len(order)) if order else 0
        if order:
            self.put(pointer, f"{len(order)}Q", *order)
        end = pointer + 8 * len(order)
        self.put(result, "3Q", pointer, end, end)
        uc.reg_write(UC_X86_REG_RAX, result)

    def project_and_place(self, rows, node_addresses, forced_order, requested_mode):
        self.order, self.solver_input = forced_order, None
        functions, placement, (cluster,) = self.place_graph(rows, node_addresses, requested_mode)
        self.applied_order = cluster.functions
        if forced_order is not None:
            assert self.applied_order == forced_order
        else:
            assert sorted(self.applied_order) == list(range(len(node_addresses)))
        return functions, placement


def cases():
    yield (), ()
    yield (FunctionNode(32, 0),), (CallSample(0, 0, 1.75, 9),)
    yield ((FunctionNode(0, 0), FunctionNode(11, 1), FunctionNode(29, 0), FunctionNode(3, 100)),
           (CallSample(2, 1, 4.25, 9), CallSample(2, 1, 0.5, 2), CallSample(1, 2, 5.25, 3), CallSample(1, 3, 0.0, 1),
            CallSample(1, 0, 0.75, 8), CallSample(3, 2, 9.5, 2), CallSample(3, 0, 8.5, 3)))
    yield ((FunctionNode(20, 8), FunctionNode(100, 0), FunctionNode(25, 1)),
           (CallSample(0, 1, (1 << 63) + 4096, 11), CallSample(2, 1, (1 << 63) + 8192, 19), CallSample(2, 2, 7.75, 0)))
    rng = Random(0x86B0F0)
    for count in (6, 11, 19, 34):
        nodes = tuple(FunctionNode(rng.randrange(0, 95), rng.randrange(0, 500)) for _ in range(count))
        calls = tuple(CallSample(source, rng.randrange(count), rng.randrange(0, 500) / 4, rng.randrange(nodes[source].size + 1))
                      for source in range(count) for _ in range(4))
        yield nodes, calls


def compare(image):
    probe = CDSortHandoffProbe(image)
    totals, witnesses = Counter(), []
    digest = hashlib.sha256()
    rng = Random(0x38274F)
    for (nodes, calls), requested, style in product(cases(), (3, 4), ("incoming", "reverse", "even_first")):
        graph = probe.build(nodes, calls)
        count = len(nodes)
        incoming = tuple(range(count))
        order = tuple(reversed(incoming)) if style == "reverse" else (incoming[::2] + incoming[1::2] if style == "even_first" else incoming)
        keys = [ORIGINAL_BASE + 0x2000 + i * 0x80 for i in range(count + 4)]
        rng.shuffle(keys)
        rows = tuple(ProfiledFunction(addr, None, rng.choice((0, None, 92)), rng.choice((0.5, 1.0, 1.0))) for addr in keys)
        records, placed = probe.project_and_place(rows, tuple(keys[:count]), order, requested)
        expected = cdsort_inputs(graph)
        assert probe.solver_input == expected, (probe.solver_input, expected)
        cluster = FunctionCluster(order, 0, 0, 0.0, False)
        assignment = assign_function_indices(graph, (cluster,), tuple(keys[:count]), rows)
        assert placed == assignment
        emitted = probe.emit(records, (), True)
        assert emitted == function_emission_order(placed.indices, ())
        totals.update(graphs=1, functions=count, calls=len(expected.calls), writer_records=len(emitted.emitted),
                      raised_counts=sum(a > b.samples for a, b in zip(expected.counts, graph.nodes, strict=True)),
                      compatibility_runs=requested == 3)
        digest.update(repr((probe.solver_input, placed, emitted)).encode("ascii"))
        if count in (3, 4) and requested == 4 and style == "reverse":
            witnesses.append(dict(sizes=expected.sizes, counts=expected.counts, calls=expected.calls, offsets=expected.offsets,
                                  supplied_order=order, assigned_offsets=placed.offsets))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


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
