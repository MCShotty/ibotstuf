"""Replay native de-vectorization block merging and repeated unreachable removal."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R13, UC_X86_REG_R15, UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDI,
    UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT, Block, Edge, EdgeKind, Graph
from ibot.reference.devectorization import linear_merge_candidate
from .audit_intel_devector_pruning import BEFORE_MERGE, DevectorPruningProbe, function_fixture
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_revector_block import RANGES as STORAGE_RANGES
from .audit_intel_split_exception_refresh import RANGES as STATE_RANGES
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import map_ranges


MERGE_BLOCK, BEFORE_ZERO_COMBINATION = 0x391C55, 0x391920
RANGES = {
    "scan_blocks_for_merge": (BEFORE_MERGE, BEFORE_ZERO_COMBINATION),
    "append_and_forward_block": (MERGE_BLOCK, 0x391C9D),
    "insert_instruction_range": STORAGE_RANGES["insert_instruction_range"],
    "exception_state_source": STATE_RANGES["propagate_block_states"],
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x3918E3, "cmp", "dword ptr [rbx + 0x20], 1"), (0x3918E9, "cmp", "dword ptr [rbx + 0x30], 1"),
        (0x3918F6, "mov", "edx, dword ptr [rbx + 0xb4]"), (0x3918FC, "cmp", "dword ptr [rdi + 0xb4], edx"),
        (0x391904, "cmp", "dword ptr [rdi + 0x30], 1"), (0x39190E, "cmp", "qword ptr [rdx], rbx"),
        (0x391C6A, "call", "0x332430"), (0x391C75, "call", "0x2c4300"),
        (0x391C93, "call", "0x2c4800"), (0x391C98, "jmp", "0x3918ac"),
        (0x29A434, "cmp", "dword ptr [rbp + 0xb4], -1"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, stop_before_combining_zero_definitions=BEFORE_ZERO_COMBINATION,
                fixtures=["decoded CFG and profiled edges", "exception state and fragment assignments",
                          "assembler metadata, allocation, and aligned memory services"])


class DevectorMergeProbe(DevectorPruningProbe):
    stop_site = BEFORE_ZERO_COMBINATION

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (
            RANGES["scan_blocks_for_merge"], RANGES["append_and_forward_block"],
            (BEFORE_ZERO_COMBINATION, BEFORE_ZERO_COMBINATION + 3),
            *(STORAGE_RANGES[name] for name in ("insert_instruction_range", "copy_into_opened_slots")),
        ), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for site, callback in ((MERGE_BLOCK, self.observe_merge), (BEFORE_MERGE, self.observe_retirement)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def observe_merge(self, uc, address, size, data):
        self.merges.append(tuple(self.block_id(uc.reg_read(register)) for register in (UC_X86_REG_RDI, UC_X86_REG_RBX)))

    def observe_pruning(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.function

    def observe_retirement(self, uc, address, size, data):
        if self.merges:
            stats = uc.reg_read(UC_X86_REG_RBP) - 0x60
            self.retirement_stats.append(self.get(stats, "I4xQ"))

    def state_after_merging(self, blocks):
        indices = {block: index for index, block in enumerate(blocks)}
        owned = self.pointer_vector(self.function + 0x3E0)
        layout = self.pointer_vector(self.function + 0x410)
        retired = self.pointer_vector(self.function + 0x3F0)
        labels = {label: i for i, label in enumerate(self.labels)}
        assert tuple(self.get(block + 0xA0, "I")[0] for block in owned) == tuple(range(len(owned)))
        assert tuple(self.get(block + 0xA4, "I")[0] for block in layout) == tuple(range(len(layout)))
        result = {}
        for block in owned:
            successor_ids = tuple(indices[dst] for dst in self.pointer_vector(block + 0x28))
            profile, count = self.get(block + 0x38, "QI")
            assert count == len(successor_ids)
            edges = tuple((dst, *self.get(profile + 16 * i, "2Q")) for i, dst in enumerate(successor_ids))
            incoming = tuple(sorted(indices[src] for src in self.pointer_vector(block + 0x18)))
            rows = tuple(row._replace(operands=tuple(
                (kind, labels[self.get(value + 0x10, "Q")[0]] if kind == SYMBOL else value)
                for kind, value in row.operands)) for row in self.read_block_code(block))
            samples, = self.get(block + 0x98, "Q")
            fragment, = self.get(block + 0xBC, "I")
            state, = self.get(block + 0xB4, "i")
            result[indices[block]] = samples, state, fragment, rows, edges, incoming
        return result, tuple(indices[block] for block in layout), tuple(indices[block] for block in retired)

    def from_post_pruning(self, counts, rows, edges, order, states, boundary, anchor, spare):
        self.merges, self.retirement_stats = [], []
        blocks, _, _ = self.prepare_graph(counts, rows, edges, spare=spare)
        owned, = self.get(self.function + 0x3E0, "Q")
        self.put(owned, f"{len(blocks)}Q", *(blocks[label] for label in order))
        for i, label in enumerate(order):
            block = blocks[label]
            self.put(block + 0xA0, "I", i)
            self.put(block + 0xB4, "iB", states[label], 1)
            self.put(block + 0xC1, "B", 1)
            self.put(block + 0xBC, "I", int(0 < boundary <= label))
        if boundary:
            first, = self.pointer_vector(self.function + 0x400)
            second, fragments = self.reserve(0x20), self.reserve(16)
            self.put(first + 0x10, "I", boundary)
            self.put(second, "Q3I", self.function + 0x400, 1, boundary, len(blocks) - boundary)
            self.put(fragments, "2Q", first, second)
            self.put(self.function + 0x400, "Q2I", fragments, 2, 2)
        if anchor is not None:
            self.put(blocks[anchor] + 0xB0, "B", 1)
        # The original function has seven stack saves and a 0x650-byte frame.
        stack = self.stack_pointer - 0x688
        for register, value in ((UC_X86_REG_RSP, stack), (UC_X86_REG_RBP, stack + 0x100),
                                (UC_X86_REG_R13, self.function), (UC_X86_REG_R15, self.context)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(BEFORE_MERGE, self.stop_site, count=600_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == self.stop_site
        return self.state_after_merging(blocks)

    def integrated(self, fixture):
        self.merges, self.retirement_stats = [], []
        return self.replay(fixture, False)


def graph_fixture(probe, links, *, extreme_counts):
    regs = probe.reg("RAX"), probe.reg("RCX")
    rows, edges = [], []
    for block, targets in enumerate(links):
        location = 0x4000 + 0x20 * block
        if len(targets) == 2:
            assert targets[1] == block + 1
            branch = (Row("JCC_1", location + 8, ((SYMBOL, targets[0]), (IMMEDIATE, 5))),)
        elif targets:
            branch = (Row("JMP_1", location + 8, ((SYMBOL, targets[0]),)),) if targets[0] != block + 1 else ()
        else:
            branch = (Row("RET64", location + 8),)
        rows.append((Row("MOV64rr", location, regs), *branch))
        edge_count = UNKNOWN_COUNT if extreme_counts and block == 0 else 500 + 101 * block
        edges.append(tuple((dst, edge_count - i, 3 + i + 2 * block) for i, dst in enumerate(targets)))
    counts = tuple((0 if block & 1 else UNKNOWN_COUNT) if extreme_counts else 3_000 + block for block in range(len(links)))
    return counts, tuple(rows), tuple(edges)


def expected(probe, encoder, counts, rows, edges, order, states, boundary, anchor):
    def size(row):
        encoder.set_instruction(probe.opcodes[row.opcode], tuple(
            (kind, EXPRESSION if kind == SYMBOL else value) for kind, value in row.operands))
        return len(encoder.encode()[0])

    anchors = frozenset() if anchor is None else frozenset((anchor,))
    live = list(order)
    bodies, successors = list(rows), list(edges)
    merges, stats, retired = [], [], []
    while True:
        blocks = tuple(Block(label, successors=tuple(
            Edge(dst, EdgeKind.JUMP, ec, mc) for dst, ec, mc in successors[label])) for label in live)
        selected = linear_merge_candidate(Graph(0, blocks, anchors), states)
        if selected is None:
            break
        predecessor, target = selected
        merges.append(selected)
        bodies[predecessor] += bodies[target]
        (_, ec, mc), = successors[predecessor]
        (destination, _, _), = successors[target]
        successors[predecessor] = ((destination, ec, mc),)
        if target in anchors:
            stats.append((0, 0))
        else:
            live.remove(target)
            retired.append(target)
            stats.append((1, sum(size(row) for row in bodies[target])))
    layout = tuple(sorted(live))
    graph = {label: (counts[label], states[label], int(0 < boundary <= label), bodies[label], successors[label],
                     tuple(source for source in layout if any(dst == label for dst, _, _ in successors[source])))
             for label in live}
    return (graph, layout, tuple(retired)), merges, stats


def compare(image):
    probe, encoder = DevectorMergeProbe(image), EmissionProbe(image)
    graphs = {
        "chain": ((1,), (2,), (3,), (4,), ()),
        "chain_to_conditional": ((1,), (2,), (4, 3), (5,), (5,), ()),
        "conditional_to_join": ((2, 1), (3,), (3,), (4,), (5,), (6,), ()),
        "nonadjacent_predecessor": ((2,), (4,), (3,), (1, 4), ()),
    }
    states = {
        "matching_state": (7,) * 7,
        "matching_unset_state": (-1,) * 7,
        "first_boundary": (7, 8, 8, 8, 8, 8, 8),
        "alternating_states": (7, 8, 7, 8, 7, 8, 7),
    }
    totals, examples = Counter(), []
    for (name, links), (state_name, state_words), reverse, split, anchored, spare, extreme in product(
        graphs.items(), states.items(), (False, True), (0, 1), (False, True), (0, 6), (False, True),
    ):
        case = (name, state_name, reverse, split, anchored, spare, extreme)
        counts, rows, edges = graph_fixture(probe, links, extreme_counts=extreme)
        order = tuple(range(len(links))) if not reverse else (0, *range(len(links) - 1, 0, -1))
        anchor = 2 if anchored else None
        state = dict(enumerate(state_words[:len(links)]))
        expected_graph, merges, stats = expected(probe, encoder, counts, rows, edges, order, state, split, anchor)
        actual = probe.from_post_pruning(counts, rows, edges, order, state, split, anchor, spare)
        assert (actual, tuple(actual[0]), probe.merges, probe.retirement_stats) == (
            expected_graph, tuple(expected_graph[0]), merges, stats), (case, actual, expected_graph, probe.merges, merges)
        retired = frozenset(actual[2])
        references_to_retired = [(label, operand) for label, record in actual[0].items()
                                 for row in record[3] for kind, operand in row.operands if kind == SYMBOL and operand in retired]
        totals.update(functions=1, merges=len(merges), retired_blocks=len(retired), retired_code_bytes=sum(n for _, n in stats),
                      cross_fragment_merges=sum(split and pred == 0 < block for pred, block in merges),
                      merges_retaining_anchored_blocks=sum(block == anchor for _, block in merges),
                      functions_with_retired_branch_labels=bool(references_to_retired))
        if not anchored and not spare and not extreme and state_name == "matching_state":
            examples.append(dict(graph=name, reverse_owned_order=reverse, fragment_boundary=split, merges=merges,
                                 retired=actual[2], retained_branch_label_references=references_to_retired))
    for move, anchor in product((False, True), repeat=2):
        fixture = function_fixture(probe, (30_000, 0, 35_000, 0), False, move, anchor, 0)
        final, graph = probe.integrated(fixture)
        expected_merge = [(1, 2)] if move else []
        assert probe.merges == expected_merge, (move, anchor, probe.cuts, probe.merges, final)
        if move:
            assert 2 not in final and graph[final.index(1)][2] == ((final.index(4), 35_000, 7),)
        totals.update(integrated_functions=1, integrated_merges=len(expected_merge))
    return dict(totals=dict(totals), examples=examples)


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
