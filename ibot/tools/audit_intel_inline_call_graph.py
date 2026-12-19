"""Replay the original call graph builder with the inliner's graph options."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_ext_tsp_inputs import RANGES as SIZE_RANGES
from .audit_intel_hfsort_graph import RANGES as GRAPH_RANGES, SUPPORT as GRAPH_SUPPORT
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_summary_scheduler import TIMERS_ENABLED, RANGES as SUMMARY_RANGES
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_pipeline import MOV, NOOP, RET, TAGS, InlinePipelineProbe
from .audit_intel_inline_schedule import RANGES as SCHEDULE_RANGES
from .audit_intel_inline_traversal import CALL_PROFILE_NAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_x86_shortening import map_ranges


BUILD, CALLBACK_TABLE, OMIT_NONE = 0x81D070, 0x1B6E630, 0x274520
VERBOSITY, DUMP_GRAPH = 0x2218340, 0x21D58B8
RANGES = {
    "build_program_call_graph": (BUILD, 0x81DA48),
    "get_fragment_size": (0x81DA70, 0x81DCBA),
    "measure_owned_instructions": (0x81DCC0, 0x81DEDE),
    "find_or_create_callee_node": (0x81DEE0, 0x81E073),
    "find_or_create_function_id": (0x38DCB0, 0x38DF5E),
    "collect_call_targets": (0x81E1C0, 0x81E669),
    "include_all_functions": (OMIT_NONE, OMIT_NONE + 3),
    "invoke_function_predicate": (0x3350C0, 0x3350D0),
    "release_function_predicate": (0x28D1D0, 0x28D1DF),
    "grow_function_pointers": (0x280930, 0x280A7C),
    "has_multiple_fragments": (0x2C3860, 0x2C3893),
    "sum_instruction_sizes": SIZE_RANGES["sum_instruction_sizes"],
    "disabled_timer_path": SUMMARY_RANGES["disabled_timer_path"],
    "destroy_disabled_timer": SCHEDULE_RANGES["destroy_disabled_timer"],
    "inliner_graph_arguments": (0x367854, 0x3678AA),
    **{name: GRAPH_RANGES[name] for name in ("construct_call_graph", "add_function_node", "insert_or_update_call_arc")},
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x367859], 1) == CALLBACK_TABLE
    assert rip_target(instructions[0x36786D], 1) == OMIT_NONE
    for site, slot, value in ((0x367899, 0x20, 1), (0x36788A, 0x28, 0), (0x367882, 0x30, 0),
                              (0x367868, 0x38, 0), (0x367854, 0x40, 0)):
        assert instructions[site].op_str == f"byte ptr [rsp + {slot:#x}], {value}"
    assert instructions[0x367896].op_str == "r9d, r9d"
    for site, mnemonic, operands in (
        (0x3678A5, "call", f"{BUILD:#x}"), (0x81D56D, "call", "0x81e1c0"),
        (0x81D5AE, "call", "0x2ffc00"), (0x81D601, "call", "0x81dee0"),
        (0x81D688, "call", "0x8646e0"), (0x81E208, "call", "qword ptr [rax + 0x5d8]"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, inliner_options=dict(scan_all_fragments=True, sampled_only=False,
                weighted=False, omit_self_calls=False, use_secondary_profile=False),
                fixtures=["decoded x86 functions and address and symbol trees", "annotation names and target profile rows",
                          "assembler context and runtime services"])


class NativeCallGraphBuilder:
    def install_call_graph_builder(self, image):
        map_ranges(self.machine, image, (*RANGES.values(), *GRAPH_SUPPORT.values()),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((CALLBACK_TABLE, CALLBACK_TABLE + 40), (0x1753EF8, 0x1753F04)),
                   UC_PROT_READ, reuse_pages=True)
        slots = struct.unpack("<5Q", read_rva(image, CALLBACK_TABLE, 40))
        self.put(CALLBACK_TABLE, "5Q", *(slot - image.OPTIONAL_HEADER.ImageBase for slot in slots))
        for page in {TIMERS_ENABLED & -0x1000, VERBOSITY & -0x1000, DUMP_GRAPH & -0x1000}:
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ)


class InlineCallGraphProbe(NativeCallGraphBuilder, InlinePipelineProbe):
    max_allocation_size = 0x8000

    def __init__(self, image):
        super().__init__(image)
        self.install_call_graph_builder(image)

    def create_call_graph(self, output, *, all_fragments=True, weighted=False, omit_self_calls=False):
        callback = self.reserve(0x40)
        self.put(callback, "2Q", CALLBACK_TABLE, OMIT_NONE)
        self.put(callback + 0x38, "Q", callback)
        for i, value in enumerate((all_fragments, False, False, weighted, omit_self_calls)):
            self.put(self.stack_pointer + 0x28 + 8 * i, "Q", int(value))
        returned = self.call(BUILD, ((UC_X86_REG_RCX, output), (UC_X86_REG_RDX, self.context),
                                     (UC_X86_REG_R8, callback), (UC_X86_REG_R9, 0)), count=600_000)
        assert returned == output and self.get(callback + 0x38, "Q") == (0,) and not self.locked

    def register_function_tree(self, addresses):
        tree = self.reserve((len(addresses) + 1) * 0x550)
        nodes = put_address_tree(self, tree, tuple((address, 0) for address in addresses), stride=0x550)
        self.functions = tuple(nodes[address] for address in addresses)
        self.put(self.context + 0xB0, "2Q", tree, len(addresses))

    def graph_for_program(self, layout, counts, *, all_fragments, weighted, omit_self_calls, profiled):
        output, _ = self.prepare_graph_program(layout, counts, profiled)
        self.create_call_graph(output, all_fragments=all_fragments, weighted=weighted, omit_self_calls=omit_self_calls)
        return self.read_graph(output)

    def prepare_graph_program(self, layout, counts, profiled, *, addresses=(0x400000, 0x401000, 0x402000)):
        pass_state, _ = self.initialize_inliner((CALL_PROFILE_NAME,), True)
        self.register_function_tree(addresses)
        symbols = write_profile_call_symbols(self, self.context, self.functions, (0, 1, 2, None))

        def call(opcode, target, tail=False):
            expr = self.reserve(0x20)
            self.put(expr, "B7xQQ", 2, 0, symbols[target])
            operands = ((SYMBOL, expr),)
            if tail:
                operands += ((MARKER, 0), (IMMEDIATE, 4 << 56))
            return Row(opcode, target + 0x400, operands)

        targets = ((1, 7), (None, 99), (2, UNKNOWN_COUNT), (1, 0))
        handles, entries = self.reserve(24), self.reserve(32 * len(targets))
        self.put(handles + 8, "Q2I", entries, len(targets), len(targets))
        for i, (target, count) in enumerate(targets):
            self.put(entries + i * 32, "4Q", symbols[target] if target is not None else 0, 0, count, 0)
        operands = ((REGISTER, 0x33),)
        if profiled:
            operands += ((MARKER, 0), (IMMEDIATE, (TAGS[CALL_PROFILE_NAME] << 56) | handles))
        programs = (
            ((MOV, call("CALL64pcrel32", 2), call("CALL64pcrel32", 3), call("CALL64pcrel32", 2)),
             (NOOP, call("JMP_4", 1, True)), (Row("CALL64r", 0x450, operands), RET)),
            ((call("CALL64pcrel32", 1), RET),),
            ((RET,),),
        )
        for i, (function, rows) in enumerate(zip(self.functions, programs, strict=True)):
            self.put(function + 0xA0, "Q", self.context)
            self.put(function + 0xF8, "B", 1)
            self.put(function + 0x1A8, "Qf", (30, UNKNOWN_COUNT, 7)[i], 1.0)
            blocks = tuple(self.reserve(0xD0) for _ in rows)
            owned = self.reserve(8 * len(rows))
            ordered = self.reserve(8 * len(rows))
            self.put(owned, f"{len(rows)}Q", *blocks)
            physical = tuple(blocks[index] for index in layout) if i == 0 else blocks
            self.put(ordered, f"{len(rows)}Q", *physical)
            self.put(function + 0x3E0, "Q2I", owned, len(rows), len(rows))
            self.put(function + 0x410, "Q2I", ordered, len(rows), len(rows))
            for j, (block, code) in enumerate(zip(blocks, rows, strict=True)):
                self.put(block + 0x68, "Q", function)
                self.put(block + 0x98, "Q", counts[j] if i == 0 else UNKNOWN_COUNT)
                self.put(block + 0xBC, "I", int(i == 0 and j == 1))
                self.write_block_code(block, code, 0)
        return pass_state + 0x40, symbols

    def read_graph(self, graph):
        ordered, end = self.get(graph + 0x98, "2Q")
        functions = tuple(self.functions.index(pointer) for pointer in self.get(ordered, f"{(end - ordered) // 8}Q"))
        begin, end = self.get(graph, "2Q")
        assert end - begin == 64 * len(functions)
        sizes, adjacency, predecessors = [], [], []
        for node in range(begin, end, 64):
            sizes.append(self.get(node, "I4xQ"))
            begin_out, end_out = self.get(node + 0x28, "2Q")
            adjacency.append(tuple(functions[i] for i in self.get(begin_out, f"{(end_out - begin_out) // 8}Q")))
            begin_in, end_in = self.get(node + 0x10, "2Q")
            predecessors.append(tuple(functions[i] for i in self.get(begin_in, f"{(end_in - begin_in) // 8}Q")))
        sentinel, arc_count = self.get(graph + 0x20, "2Q")
        cursor, = self.get(sentinel, "Q")
        arcs = {}
        while cursor != sentinel:
            source, dest, weight, normalized, offset_sum = self.get(cursor + 16, "2Q3d")
            assert normalized == 0.0 and len(arcs) < arc_count
            arcs[functions[source], functions[dest]] = weight, offset_sum
            cursor, = self.get(cursor, "Q")
        assert len(arcs) == arc_count
        return functions, tuple(sizes), tuple(adjacency), tuple(predecessors), arcs


def expected_graph(layout, counts, all_fragments, weighted, omit_self_calls, profiled):
    order = [0]
    weights, offsets = {}, {}
    position = 0
    for block in layout:
        if block == 0:
            calls = ((2, counts[0], 3), (2, counts[0], 13))
            size = 18
        elif block == 1 and all_fragments:
            calls, size = ((1, counts[1], 1),), 6
        elif block == 2:
            calls = ((1, 7, 0), (2, UNKNOWN_COUNT, 0), (1, 0, 0)) if profiled else ()
            size = 3
        else:
            continue
        for callee, count, offset in calls:
            if callee not in order:
                order.append(callee)
            key = 0, callee
            weight = count if weighted and count != UNKNOWN_COUNT else 1
            weights[key] = weights.get(key, 0) + weight
            offsets[key] = offsets.get(key, 0) + (position + offset) * weight
        position += size
    for function in (1, 2):
        if function not in order:
            order.append(function)
    if not omit_self_calls:
        weights[1, 1] = 1
        offsets[1, 1] = 0
    sizes = {0: (27, 30), 1: (6, 0), 2: (1, 7)}
    adjacency = tuple(tuple(target for source, target in weights if source == function) for function in order)
    predecessors = tuple(tuple(source for source, target in weights if target == function) for function in order)
    arcs = {key: (float(weight), float(offsets[key])) for key, weight in weights.items()}
    return tuple(order), tuple(sizes[function] for function in order), adjacency, predecessors, arcs


def compare(image):
    probe = InlineCallGraphProbe(image)
    totals, witnesses = Counter(), []
    for layout, counts, all_fragments, weighted, omit_self_calls, profiled in product(
        ((0, 1, 2), (1, 2, 0), (2, 0, 1)), ((22, 6, 13), (UNKNOWN_COUNT, 0, 0), (0, UNKNOWN_COUNT, 12)),
        (False, True), (False, True), (False, True), (False, True),
    ):
        options = dict(all_fragments=all_fragments, weighted=weighted, omit_self_calls=omit_self_calls, profiled=profiled)
        actual = probe.graph_for_program(layout, counts, **options)
        expected = expected_graph(layout, counts, **options)
        assert actual == expected, (layout, counts, options, actual, expected)
        order, _, _, _, arcs = actual
        totals.update(cases=1, call_arcs=len(arcs), nodes=len(order), self_arcs=int((1, 1) in arcs))
        if counts == (22, 6, 13) and layout == (0, 1, 2) and all_fragments and profiled and not omit_self_calls:
            witnesses.append(dict(weighted=weighted, node_order=order, arcs=[(*key, *value) for key, value in arcs.items()]))
    return dict(comparisons=dict(totals), graph_witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
