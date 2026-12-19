"""Replay native dominator and loop construction, profile summaries, and loop refresh."""

import argparse
from collections import Counter
from dataclasses import asdict
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT, Block, Edge, EdgeKind, Graph
from ibot.reference.loop_analysis import LoopAnalysis, NaturalLoop, analyze_natural_loops
from .audit_intel_icp_index_vector import IndexVectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


DISCOVER, DOMINATORS, LOOPS = 0x299AE0, 0x2B1810, 0x292D00
RANGES = {
    "refresh_loop_analysis_and_summarize_profiles": (DISCOVER, 0x29A274),
    "construct_dominator_tree": (DOMINATORS, 0x2B1AAA),
    "find_backedges_and_construct_loops": (LOOPS, 0x293544),
    "populate_loop_blocks_in_cfg_order": (0x2AE0B0, 0x2AE394),
}
CODE = (
    (0x270000, 0x2B8000), (0x450000, 0x453000), (0xA0CC0, 0xA0E7B), (0x3B74B0, 0x3B76A0),
    (0x3B8340, 0x3B843C), (0x3BAB10, 0x3BAB2E), (0x172A20, 0x172BFE),
)
QUALITY_ONE = 0x1753EF8
DATA = ((0x215BEC0, 0x215BEC8), (0x1753750, 0x1753760), (0x1754140, 0x1754150), (QUALITY_ONE, QUALITY_ONE + 4))
GRAPHS = {
    "linear": ((1,), (2,), ()),
    "self_loop": ((1,), (1, 2), ()),
    "entry_loop": ((0, 1), ()),
    "one_latch": ((1,), (2,), (1, 3), ()),
    "two_latches": ((1,), (2, 3), (1, 4), (1, 4), ()),
    "siblings": ((1, 2), (1, 3), (2, 3), ()),
    "nested": ((1,), (2,), (3,), (2, 4), (1, 5), ()),
    "nested_siblings": ((1,), (2, 4), (3,), (2, 6), (5,), (4, 6), (1, 7), ()),
    "triple_nesting": ((1,), (2,), (3,), (4,), (3, 5), (2, 6), (1, 7), ()),
    "wide_loop": tuple((i + 1,) for i in range(16)) + ((1, 17), ()),
    "two_exits": ((1,), (2, 4), (3, 5), (1, 4), (), ()),
    "irreducible_cycle": ((1, 2), (2, 3), (1, 3), ()),
    "unreachable_cycle": ((1,), (2,), (), (3,)),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x299DC7], 1) == QUALITY_ONE
    assert struct.unpack("<f", read_rva(image, QUALITY_ONE, 4)) == (1.0,)
    for site, mnemonic, operands in (
        (0x299B11, "cmp", "qword ptr [rcx + 0xb0], r14"), (0x299BBD, "call", "0x2b1810"),
        (0x299C53, "call", "0x292bb0"), (0x299CAA, "call", "0x292d00"),
        (0x299F0F, "cmp", "qword ptr [r13 + 0x1a8], -1"), (0x299F26, "ucomiss", "xmm0, xmm6"),
        (0x29A01F, "add", "qword ptr [rsi + 0x98], rax"),
        (0x29A04E, "sub", "rax, qword ptr [rsi + 0x98]"),
        (0x29A1A8, "add", "qword ptr [rsi + 0xa8], rax"),
        (0x293515, "call", "0x2ae0b0"), (0x2AE230, "call", "0x292210"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    code = {hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest() for start, end in CODE}
    return dict(ranges=ranges, mapped_code_sha256=code,
                fixtures=["function entry, owned and layout order, reciprocal CFG edges and raw profile words",
                          "Windows ABI stack and runtime allocation, copy and fill services"])


def write_block_graph(probe, function, blocks, links, layout):
    order = probe.reserve(8 * len(links))
    probe.put(order, f"{len(links)}Q", *(blocks[label] for label in layout))
    for slot in (0x3E0, 0x410):
        probe.put(function + slot, "Q2I", order, len(links), len(links))
    for label, block in enumerate(blocks):
        probe.put(block + 0x68, "Q", function)
        predecessors = tuple(i for i, targets in enumerate(links) if label in targets)
        for offset, edges in ((0x18, predecessors), (0x28, links[label])):
            data = probe.reserve(max(8, 8 * len(edges)))
            probe.put(data, f"{len(edges)}Q", *(blocks[i] for i in edges))
            probe.put(block + offset, "Q2I", data, len(edges), len(edges))
        profiles = probe.reserve(max(16, 16 * len(links[label])))
        probe.put(block + 0x38, "Q2I", profiles, len(links[label]), len(links[label]))


class LoopAnalysisProbe(IndexVectorProbe):
    stack_pointer = 0x6D0F008
    heap_size = 0x20000
    max_allocation_size = 0x5000

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(0x6D00000, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        services = ((0x281280, self.allocate), (0x281290, self.release), (0x172CE00, self.fill))
        map_ranges(self.machine, image, (*CODE, *((site, site + 1) for site, _ in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        for site, handler in services:
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.observe_dominators, begin=DOMINATORS, end=DOMINATORS)

    def fill(self, uc, address, size, data):
        start, value, length = (uc.reg_read(register) for register in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert length < self.max_allocation_size
        uc.mem_write(start, bytes((value & 255,)) * length)
        uc.reg_write(UC_X86_REG_RAX, start)

    def observe_dominators(self, uc, address, size, data):
        self.dominator_builds += 1

    def prepare(self, links, layout):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.dominator_builds = 0
        self.function = self.reserve(0x500)
        self.blocks = tuple(self.reserve(0xD0) for _ in links)
        self.wire_cfg(links, layout)

    def wire_cfg(self, links, layout):
        write_block_graph(self, self.function, self.blocks, links, layout)

    def read_map(self, header):
        table, used, erased, size = self.get(header, "Q3I")
        ids = {block: label for label, block in enumerate(self.blocks)}
        slots = (self.get(table + 16 * i, "2Q") for i in range(size))
        entries = {ids[key]: value for key, value in slots if key in ids}
        assert len(entries) == used and erased == 0
        return entries

    def read_analysis(self):
        loops, tree = self.get(self.function + 0xA8, "2Q")
        dominators = self.read_map(tree + 0x18)
        parents = []
        for label, node in sorted(dominators.items()):
            block, parent, depth = self.get(node, "2QI")
            assert block == self.blocks[label]
            if parent:
                ancestor, _, ancestor_depth = self.get(parent, "2QI")
                assert depth == ancestor_depth + 1 and dominators[self.blocks.index(ancestor)] == parent
                parents.append((label, self.blocks.index(ancestor)))
            else:
                assert depth == 0 and self.get(tree + 0x30, "Q") == (node,)
                parents.append((label, None))
        loop_headers, depths = {}, []

        def decode_loop(address, parent, depth):
            assert self.get(address, "Q") == (parent,)
            child_begin, child_end = self.get(address + 8, "2Q")
            block_begin, block_end = self.get(address + 0x20, "2Q")
            members = tuple(self.blocks.index(self.get(slot, "Q")[0]) for slot in range(block_begin, block_end, 8))
            loop_headers[address] = members[0]
            depths.append(depth)
            children = tuple(decode_loop(self.get(slot, "Q")[0], address, depth + 1)
                             for slot in range(child_begin, child_end, 8))
            return NaturalLoop(members, children, self.get(address + 0x98, "3Q"))

        start, end = self.get(loops + 0x18, "2Q")
        roots = tuple(decode_loop(self.get(slot, "Q")[0], 0, 1) for slot in range(start, end, 8))
        membership = tuple(sorted((block, loop_headers[node]) for block, node in self.read_map(loops).items()))
        assert self.get(loops + 0x98, "3I") == (len(roots), len(depths), max(depths, default=0))
        return LoopAnalysis(tuple(parents), roots, membership), loops, tree

    def seed_profiles(self, graph, block_counts, function_count, quality):
        self.put(self.function + 0x1A8, "Qf", function_count, quality)
        for row in graph.blocks:
            block = self.blocks[row.label]
            self.put(block + 0x98, "Q", block_counts[row.label])
            profiles, = self.get(block + 0x38, "Q")
            for i, edge in enumerate(row.successors):
                self.put(profiles + 16 * i, "2Q", edge.samples, edge.misses)

    def discover(self, graph, block_counts, function_count, quality):
        self.seed_profiles(graph, block_counts, function_count, quality)
        self.call(DISCOVER, ((UC_X86_REG_RCX, self.function),), count=600_000)
        return self.read_analysis()


def comparison_input(links, layout, profile):
    mode, count, quality = profile
    blocks = []
    counts = {}
    for label in layout:
        if mode == "zero":
            counts[label] = 0
            weights = (0,) * len(links[label])
        elif mode == "overflow":
            counts[label] = label
            weights = tuple(UNKNOWN_COUNT - 17 * label - 5 * i for i in range(len(links[label])))
        else:
            counts[label] = 100 + label * 7
            weights = tuple(UNKNOWN_COUNT if mode == "unknown_edges" else 10 * label + i for i in range(len(links[label])))
        edges = tuple(Edge(target, EdgeKind.JUMP, weight, 3 + i)
                      for i, (target, weight) in enumerate(zip(links[label], weights, strict=True)))
        blocks.append(Block(label, successors=edges))
    return Graph(0, tuple(blocks)), counts, count, quality


def compare(image):
    probe = LoopAnalysisProbe(image)
    profiles = (
        ("nominal", 1_000, 1.0), ("zero", 0, 1.0), ("overflow", 100, 1.0),
        ("unknown_edges", 1_000, 1.0), ("unknown_function", UNKNOWN_COUNT, 1.0), ("below_quality", 1_000, 0.9999999403953552),
        ("above_quality", 1_000, 1.0000001192092896), ("nan_quality", 1_000, float("nan")),
    )
    totals, witnesses = Counter(), []
    for (name, original), reverse_edges, reverse_layout, profile in product(
        GRAPHS.items(), (False, True), (False, True), profiles,
    ):
        links = tuple(tuple(reversed(targets)) if reverse_edges else targets for targets in original)
        layout = (0, *range(len(links) - 1, 0, -1)) if reverse_layout else tuple(range(len(links)))
        probe.prepare(links, layout)
        for refresh in (False, True):
            current_profile = profiles[0] if refresh else profile
            args = comparison_input(links, layout, current_profile)
            actual, loop_info, dominators = probe.discover(*args)
            expected = analyze_natural_loops(*args)
            case = (name, reverse_edges, reverse_layout, current_profile, refresh)
            assert actual == expected, (case, actual, expected)
            assert probe.dominator_builds == 1
            if refresh:
                assert dominators == previous_dominators and loop_info != previous_info
                assert previous_info not in probe.allocations
                totals.update(refreshes=1)
            previous_info, previous_dominators = loop_info, dominators
            totals.update(discoveries=1, reachable_blocks=len(actual.dominators),
                          analyzed_loop_memberships=len(actual.membership), root_loops=len(actual.roots))
            if not refresh and not reverse_edges and not reverse_layout and name in (
                "nested_siblings", "two_latches", "irreducible_cycle", "unreachable_cycle",
            ) and current_profile[0] in ("nominal", "overflow", "unknown_edges", "unknown_function"):
                witnesses.append(dict(graph=name, profile=profile[0], analysis=asdict(actual)))
    return dict(totals=dict(totals), witnesses=witnesses)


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
