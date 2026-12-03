"""Replay the default Intel function-order pass from decoded profiled functions."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
import math
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_GS_BASE, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R11, UC_X86_REG_RAX, UC_X86_REG_RBP,
    UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_order import (
    CallArc, CallGraph, CallSample, FunctionCluster, FunctionNode, FunctionPlacement, ProfiledFunction, assign_function_indices,
    function_emission_order, hfsort_layout, measure_call_graph_block, normalize_call_graph, use_saved_function_calls,
)
from .audit_intel_function_emission_order import ORIGINAL_BASE, FunctionEmissionOrderProbe
from .audit_intel_function_order_options import FUNCTION_WORKER
from .audit_intel_hfsort_graph import CONSTRUCT, RANGES as GRAPH_RANGES
from .audit_intel_hfsort_layout import CONSTANTS, RANGES as SORT_RANGES, SUPPORT as SORT_SUPPORT, ZERO_MEMORY
from .audit_intel_hfsort_placement import APPLIED, ASSIGNED, INVALID_INDEX, RANGES as PLACEMENT_RANGES, STATS_RETURN
from .audit_intel_icp_call_candidates import HEAP as WRITER_HEAP
from .audit_intel_inline_call_graph import BUILD, InlineCallGraphProbe, VERBOSITY
from .audit_intel_inline_pass import RANGES as INLINE_RANGES
from .audit_intel_layout_modes import DEFAULT_FUNCTION_MODE, FUNCTION_DISPATCH, FUNCTION_MODE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


PREDICATE_TABLE, TLS = 0x1B6ECA0, 0x60B0000
NORMALIZED = 0x3825A7
MEMSET_THUNK = 0x203A30
FLAGS = (
    ("cg-from-perf-data", 0x220A3D8, 0x214658, 0x214698, 1),
    ("reorder-functions-use-hot-size", 0x220A4B8, 0x214128, 0x214160, 1),
    ("cg-use-split-hot-size", 0x220AAE8, 0x214868, 0x2148A8, 0),
    ("use-edge-counts", 0x220A810, 0x214558, 0x214590, 1),
    ("cg-ignore-recursive-calls", 0x220A8F0, 0x214768, 0x2147A0, 1),
)
ADDRESSES = tuple(ORIGINAL_BASE + 0x6000 + i * 0x1000 for i in range(3))
RANGES = {
    "build_normalize_and_dispatch_function_order": (FUNCTION_WORKER, 0x3825FB),
    "build_graph_function_predicate": (0x385300, 0x385338),
    **{name + "_default": (name_site, default_site + 7) for name, _, name_site, default_site, _ in FLAGS},
}
SUPPORT = (
    *SORT_RANGES.values(), *SORT_SUPPORT.values(), *PLACEMENT_RANGES.values(), (STATS_RETURN, 0x382442),
    GRAPH_RANGES["normalize_arc_weight_and_offset"], (0x384AD0, 0x384BBC), (0x5509F0, 0x550A3E),
    (0x273FC0, 0x27402C), (0x282760, 0x2827B5), (0x384A70, 0x384AC4),
    *(INLINE_RANGES[name] for name in ("move_built_call_graph", "destroy_call_graph_nodes", "finish_call_graph_storage", "release_graph_function_index",
                                     "release_graph_arc_index", "release_graph_nodes")),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for name, address, name_site, default_site, default in FLAGS:
        assert image.get_string_at_rva(rip_target(instructions[name_site], 1)) == name.encode("ascii")
        assert rip_target(instructions[default_site], 0) == address and instructions[default_site].operands[1].imm == default
    for site, mnemonic, operands in (
        (0x38257F, "call", hex(BUILD)), (0x38258C, "call", "0x365d30"), (0x3825A2, "call", "0x8647f0"),
        (0x385310, "cmp", "qword ptr [rdx + 0x1a8], -1"), (0x38531D, "cmp", "byte ptr [rdx + 0x2b], 2"),
    ):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operands), hex(site)
    assert rip_target(instructions[0x38251E], 1) == PREDICATE_TABLE
    return dict(ranges=ranges, defaults={name: bool(default) for name, _, _, _, default in FLAGS},
                support_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                for start, end in SUPPORT},
                components=["inline-call-graph.json", "hfsort-layout.json", "hfsort-placement.json", "function-emission-order.json"],
                synthetic_inputs=["decoded x86 instructions, basic-block layout and profile counts", "symbol and annotation tables",
                                  "runtime allocation and copying", "writer context rebuilt from the output index handoff"])


class NativeFunctionOrderPipeline:
    def install_function_order_pipeline(self, image):
        map_ranges(self.machine, image, (RANGES["build_normalize_and_dispatch_function_order"],
                                        RANGES["build_graph_function_predicate"], *SUPPORT, (ZERO_MEMORY, ZERO_MEMORY + 1),
                                        (MEMSET_THUNK, MEMSET_THUNK + 1),
                                        (FUNCTION_DISPATCH, FUNCTION_DISPATCH + 32)), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (*CONSTANTS, (PREDICATE_TABLE, PREDICATE_TABLE + 40)), UC_PROT_READ, reuse_pages=True)
        for page in {address & -0x1000 for _, address, _, _, _ in FLAGS} | {FUNCTION_MODE & -0x1000}:
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        slots = struct.unpack("<5Q", read_rva(image, PREDICATE_TABLE, 40))
        self.put(PREDICATE_TABLE, "5Q", *(pointer - image.OPTIONAL_HEADER.ImageBase for pointer in slots))
        self.machine.mem_map(TLS, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.reg_write(UC_X86_REG_GS_BASE, TLS)
        self.put(TLS + 0x10, "Q", (self.stack_pointer & -0x1000) - 0x5000)
        for site in (ZERO_MEMORY, MEMSET_THUNK):
            self.machine.mem_write(site, b"\xc3")
        for site, callback in ((ZERO_MEMORY, self.memset), (MEMSET_THUNK, self.memset), (BUILD, self.record_options),
                               (NORMALIZED, self.record_graph), (ASSIGNED, self.record_placement)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def memset(self, uc, address, size, data):
        destination, byte, length = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert length < 0x8000
        uc.mem_write(destination, bytes((byte & 0xFF,)) * length)
        uc.reg_write(UC_X86_REG_RAX, destination)

    def record_options(self, uc, address, size, data):
        stack = uc.reg_read(UC_X86_REG_RSP)
        self.options = (uc.reg_read(UC_X86_REG_R9) & 0xFF, *(self.get(stack + slot, "B")[0] for slot in range(0x28, 0x50, 8)))

    def vector(self, pointer, step):
        begin, end, capacity = self.get(pointer, "3Q")
        assert begin <= end <= capacity and (end - begin) % step == 0
        return range(begin, end, step)

    def ordinals(self, pointer):
        return tuple(self.get(row, "Q")[0] for row in self.vector(pointer, 8))

    def record_graph(self, uc, address, size, data):
        graph = self.pass_state + 0x10
        nodes = tuple(self.vector(graph, 0x40))
        self.node_order = tuple(self.functions.index(pointer) for pointer in self.ordinals(graph + 0x98))
        assert len(self.node_order) == len(nodes)
        head, count = self.get(graph + 0x20, "2Q")
        row, = self.get(head, "Q")
        arcs = []
        for _ in range(count):
            assert row != head
            arcs.append(CallArc(*self.get(row + 0x10, "2Q3d")))
            row, = self.get(row, "Q")
        assert row == head
        self.graph = CallGraph(tuple(FunctionNode(*self.get(node, "I4xQ")) for node in nodes), tuple(arcs),
                               tuple(self.ordinals(node + 0x10) for node in nodes), tuple(self.ordinals(node + 0x28) for node in nodes))

    def record_placement(self, uc, address, size, data):
        pointer, count = uc.reg_read(UC_X86_REG_RSI), len(self.node_order)
        offsets = self.get(pointer, f"{count}Q") if count else ()
        self.placement = offsets, uc.reg_read(UC_X86_REG_RBX), uc.reg_read(UC_X86_REG_R11)

    def prepare_function_order(self, rows, states):
        self.pass_state = self.reserve(0xD0)
        assert self.call(CONSTRUCT, ((UC_X86_REG_RCX, self.pass_state + 0x10),), count=10_000) == self.pass_state + 0x10
        for function, row, state in zip(self.functions, rows, states, strict=True):
            self.put(function + 0x60, "Q", row.address)
            self.put(function + 0x2B, "B", state)
            self.put(function + 0x290, "I", INVALID_INDEX if row.index is None else row.index)
            self.put(function + 0x1A8, "Qf", UNKNOWN_COUNT if row.count is None else row.count, row.profile_quality)

    def order_prepared(self, rows, graph_options, *, mode=DEFAULT_FUNCTION_MODE, instruction_limit=1_000_000):
        for (_, address, _, _, _), value in zip(FLAGS, graph_options, strict=True):
            self.put(address, "B", value)
        self.options, self.graph, self.placement = None, None, None
        self.put(FUNCTION_MODE, "B", mode)
        self.put(VERBOSITY, "I", 0)
        for register, value in ((UC_X86_REG_RSP, self.stack_pointer), (UC_X86_REG_RCX, self.pass_state),
                                (UC_X86_REG_RDX, 0), (UC_X86_REG_R8, self.context)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(FUNCTION_WORKER, APPLIED, count=instruction_limit)
        assert self.machine.reg_read(UC_X86_REG_RIP) == APPLIED and self.get(self.context + 0x424, "B") == (1,) and not self.locked
        assert self.options == (graph_options[0], 0, *graph_options[1:]) and self.graph is not None and self.placement is not None
        indices = {row.address: self.get(pointer + 0x290, "I")[0] for pointer, row in zip(self.functions, rows, strict=True)}
        frame = self.machine.reg_read(UC_X86_REG_RBP)
        clusters = []
        for pointer in self.vector(frame - 0x68, 0x40):
            samples, size, density, frozen = self.get(pointer + 0x20, "QI4xdB")
            clusters.append(FunctionCluster(self.ordinals(pointer + 8), samples, size, density, bool(frozen)))
        placement = FunctionPlacement({address: None if index == INVALID_INDEX else index for address, index in indices.items()},
                                      *self.placement)
        return tuple(clusters), placement


class FunctionOrderPipelineProbe(NativeFunctionOrderPipeline, InlineCallGraphProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_function_order_pipeline(image)

    def order(self, layout, counts, rows, states, profiled, weighted, omit_self_calls):
        self.prepare_order(layout, counts, rows, states, profiled)
        return self.order_prepared(rows, (1, 1, 0, weighted, omit_self_calls))

    def prepare_order(self, layout, counts, rows, states, profiled):
        _, symbols = self.prepare_graph_program(layout, counts, profiled, addresses=ADDRESSES)
        self.prepare_function_order(rows, states)
        return symbols


def expected_graph(layout, counts, rows, states, profiled, weighted, omit_self_calls, *,
                   has_multiple_fragments=False, use_hot_size=True, use_split_hot_size=False,
                   use_perf_data=True, saved_calls=()):
    included = {i for i, (row, state) in enumerate(zip(rows, states, strict=True)) if row.count is not None and state == 2}
    node_order, calls = [], []

    def add_node(index):
        if index not in node_order:
            node_order.append(index)
        return node_order.index(index)

    def add_call(source, destination, count, offset):
        if destination in included and (source != destination or not omit_self_calls):
            calls.append(CallSample(add_node(source), add_node(destination), count if weighted and count != UNKNOWN_COUNT else 1, offset))

    fragments, block_sizes = (0, 1, 0), (18, 6, 3)
    measured = tuple(measure_call_graph_block(fragment, count, use_hot_size=use_hot_size,
                                              has_multiple_fragments=has_multiple_fragments,
                                              use_split_hot_size=use_split_hot_size)
                     for fragment, count in zip(fragments, counts, strict=True))
    function_size = sum(size for size, use in zip(block_sizes, measured, strict=True) if use)
    if 0 in included and use_saved_function_calls(rows[0].profile_quality, bool(saved_calls), use_perf_data):
        add_node(0)
        for target, offset, count, _ in saved_calls:
            add_call(0, target, count, min(offset, function_size))
    elif 0 in included:
        add_node(0)
        position = 0
        for block in layout:
            if block == 0:
                add_call(0, 2, counts[0], position + (3 if measured[block] else 0))
                add_call(0, 2, counts[0], position + (13 if measured[block] else 0))
            elif block == 2:
                if profiled:
                    for target, weight in ((1, 7), (2, UNKNOWN_COUNT), (1, 0)):
                        add_call(0, target, weight, position)
            if not fragments[block] and measured[block]:
                position += block_sizes[block]
    if 1 in included:
        add_node(1)
        add_call(1, 1, UNKNOWN_COUNT, 0)
    if 2 in included:
        add_node(2)
    sizes = (function_size, 6, 1)
    nodes = tuple(FunctionNode(sizes[index], rows[index].count) for index in node_order)
    return tuple(node_order), normalize_call_graph(nodes, calls)


def compare(image):
    probe, writer = FunctionOrderPipelineProbe(image), FunctionEmissionOrderProbe(image)
    totals, examples, digest = Counter(), [], hashlib.sha256()
    for layout, counts, profiles, states, profiled, weighted, omit_self in product(
        ((0, 1, 2), (2, 0, 1)), ((22, 6, 13), (UNKNOWN_COUNT, 0, 12)),
        ((30, None, 7), (30, 15, 7), (0, 0, None)), ((2, 2, 2), (2, 1, 2), (1, 1, 1)),
        (False, True), (False, True), (False, True),
    ):
        rows = tuple(ProfiledFunction(address, None, count, 1.0) for address, count in zip(ADDRESSES, profiles, strict=True))
        node_order, graph = expected_graph(layout, counts, rows, states, profiled, weighted, omit_self)
        clusters, placement = probe.order(layout, counts, rows, states, profiled, weighted, omit_self)
        emitted = verify_placement(probe, writer, node_order, graph, rows, clusters, placement)
        totals.update(runs=1, graph_nodes=len(graph.nodes), call_arcs=len(graph.arcs), accepted_clusters=len(clusters),
                      omitted_functions=len(rows) - len(graph.nodes), default_options=weighted and omit_self,
                      writer_records=len(emitted.emitted))
        digest.update(repr((node_order, graph, clusters, placement, emitted)).encode("ascii"))
        if profiled and weighted and omit_self and states == (2, 2, 2) and counts == (22, 6, 13) and all(profiles):
            examples.append(dict(block_order=layout, graph_nodes=graph.nodes, graph_arcs=graph.arcs,
                                 cluster_members=[row.functions for row in clusters], offsets=placement.offsets))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), examples=examples)


def verify_placement(probe, writer, node_order, graph, rows, clusters, placement, *, expected_clusters=None):
    assert probe.node_order == node_order and probe.graph.nodes == graph.nodes, (probe.node_order, probe.graph.nodes, node_order, graph.nodes)
    assert probe.graph[2:] == graph[2:]
    actual_arcs = {(arc.caller, arc.callee): arc for arc in probe.graph.arcs}
    assert len(actual_arcs) == len(graph.arcs)
    for expected in graph.arcs:
        actual = actual_arcs[expected.caller, expected.callee]
        assert all(left == right or (math.isnan(left) and math.isnan(right)) for left, right in zip(actual, expected, strict=True)), (actual, expected)
    if expected_clusters is None:
        expected_clusters = hfsort_layout(graph).clusters
    assert len(clusters) == len(expected_clusters), (clusters, expected_clusters)
    for actual, expected in zip(clusters, expected_clusters, strict=True):
        assert (actual.functions, actual.samples, actual.size, actual.frozen) == (
            expected.functions, expected.samples, expected.size, expected.frozen), (actual, expected)
        assert actual.density == expected.density or (math.isnan(actual.density) and math.isnan(expected.density))
    keys = tuple(rows[index].address for index in node_order)
    assert placement == assign_function_indices(graph, expected_clusters, keys, rows)
    writer.cursor, writer.allocations = WRITER_HEAP, {}
    records = writer.seed_functions(tuple(row._replace(index=placement.indices[row.address]) for row in rows))
    emitted = writer.emit(records, (), True)
    assert emitted == function_emission_order(placement.indices, ())
    return emitted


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
