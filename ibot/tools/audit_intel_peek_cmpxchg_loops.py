"""Run native loop discovery and grouping of locked compare-exchange sites."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R12, UC_X86_REG_R15, UC_X86_REG_RIP, UC_X86_REG_RSP

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.loop_analysis import analyze_natural_loops
from .audit_intel_icp_index_vector import IMMEDIATE
from .audit_intel_loop_analysis import GRAPHS, LoopAnalysisProbe, comparison_input
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_peek_cmpxchg_candidates import (
    ROW_LAYOUT, SCANNED, PeekCmpxchgCandidateProbe, candidates, compare_exchange, inst,
)
from .audit_intel_x86_shortening import map_ranges


GROUPED = 0x34F35D
EMPTY, DELETED = UNKNOWN_COUNT - 0xFFF, UNKNOWN_COUNT - 0x1FFF
RANGES = {
    "group_compare_exchange_candidates": (SCANNED, GROUPED),
    "collect_unreachable_blocks": (0x34FF30, 0x3506DF),
    "check_loop_membership": (0x2923D0, 0x29240B),
    "initialize_loop_candidate_table": (0x351520, 0x3515D9),
    "lookup_loop_candidate": (0x351D50, 0x351E15),
    "insert_block_into_reachability_set": (0x352190, 0x35223B),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x34EDF0, "call", "0x299ae0"), (0x34EE54, "call", "0x34ff30"),
        (0x34EF51, "je", "0x34f32c"), (0x34EFFC, "cmp", "qword ptr [rsi + 8], rax"),
        (0x34F1D9, "mov", "qword ptr [rax], 0xffffffffffffe000"), (0x34F1E8, "cmp", "dword ptr [rdx + 0x30], 2"),
        (0x34F200, "call", "0x2923d0"), (0x34F20E, "call", "0x2923d0"),
        (0x34F216, "je", "0x34f32c"), (0x34F301, "mov", "qword ptr [rdx], rsi"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["locked compare-exchange blocks, reciprocal CFG edges and profile words",
                                         "native candidate collection, reachability and natural-loop discovery",
                                         "runtime allocation, byte copying and filling"])


class PeekCmpxchgLoopProbe(PeekCmpxchgCandidateProbe, LoopAnalysisProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def live_entries(self, address, stride):
        table, count, erased, capacity = self.get(address, "Q3I")
        slots = range(table, table + stride * capacity, stride)
        keys = {slot: self.get(slot, "Q")[0] for slot in slots}
        entries = {key: slot for slot, key in keys.items() if key not in (EMPTY, DELETED)}
        assert len(entries) == count and tuple(keys.values()).count(DELETED) == erased
        return entries

    def group(self, links, layout, body, profile):
        raw, _ = self.scan(tuple(body[label] for label in layout))
        assert raw
        state = self.machine.reg_read(UC_X86_REG_R12)
        self.function, = self.get(state, "Q")
        block_list, = self.get(self.function + 0x3E0, "Q")
        physical = self.get(block_list, f"{len(links)}Q")
        self.blocks = tuple(physical[layout.index(label)] for label in range(len(links)))
        self.wire_cfg(links, layout)
        self.seed_profiles(*profile)
        self.dominator_builds = 0
        self.machine.ctl_flush_tb()
        self.machine.emu_start(SCANNED, GROUPED, count=800_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == GROUPED and self.dominator_builds == 1
        analysis, loops, _ = self.read_analysis()
        block_ids = {address: label for label, address in enumerate(self.blocks)}
        loop_ids = {}
        for node in set(self.read_map(loops).values()):
            begin, = self.get(node + 0x20, "Q")
            loop_ids[node] = block_ids[self.get(begin, "Q")[0]]

        stack = self.machine.reg_read(UC_X86_REG_RSP)
        unreachable = set(map(block_ids.__getitem__, self.live_entries(state + 0x10, 8)))
        rejected = set(map(loop_ids.__getitem__, self.live_entries(stack + 0x70, 8)))
        selected = {}
        for loop, entry in self.live_entries(stack + 0x50, 0x50).items():
            block, instruction, *fields = self.get(entry + 8, ROW_LAYOUT)
            start, = self.get(block, "Q")
            label, index = block_ids[block], (instruction - start) // 32
            original, = (row[2:] for row in raw if (layout[row[0]], row[1]) == (label, index))
            assert tuple(fields) == original
            selected[loop_ids[loop]] = label, index
        assert self.machine.reg_read(UC_X86_REG_R15) == len(selected)
        return analysis, unreachable, selected, rejected


def groups(analysis, links, layout, body):
    membership = dict(analysis.membership)
    leaf_members = {}
    pending = list(analysis.roots)
    while pending:
        loop = pending.pop()
        if loop.children:
            pending.extend(loop.children)
        else:
            leaf_members[loop.blocks[0]] = set(loop.blocks)
    selected, rejected = {}, set()
    ordered_blocks = tuple(body[label] for label in layout)
    for block, index, *_ in candidates(ordered_blocks):
        label = layout[block]
        header = membership.get(label)
        if header not in leaf_members:
            continue
        if header in selected:
            del selected[header]
            rejected.add(header)
        elif header not in rejected and len(links[label]) == 2:
            first, second = (target in leaf_members[header] for target in links[label])
            if first != second:
                selected[header] = label, index
    return selected, rejected


def compare(image):
    probe = PeekCmpxchgLoopProbe(image)
    lock = inst("LOCK_PREFIX")
    compare_exchanges = tuple(compare_exchange(width, 51, 0, 1, (IMMEDIATE, 8), 0, source)
                              for width, source in ((32, 27), (64, 56)))
    shapes = {
        **{name: GRAPHS[name] for name in ("linear", "self_loop", "one_latch", "two_latches", "nested", "siblings",
                                           "two_exits", "wide_loop", "irreducible_cycle", "unreachable_cycle")},
        "two_inside_successors": ((1,), (1, 2), (1, 3), ()),
        "three_successors": ((1,), (1, 2, 3), (), ()),
    }
    totals = Counter()
    witnesses = []
    for (shape, links), reverse_edges, reverse_layout in product(shapes.items(), (False, True), (False, True)):
        if reverse_edges:
            links = tuple(tuple(reversed(outgoing)) for outgoing in links)
        layout = (0, *range(len(links) - 1, 0, -1)) if reverse_layout else tuple(range(len(links)))
        sites = tuple((i,) for i in range(len(links))) + tuple((i, i) for i in range(len(links)))
        sites += tuple((i, i + 1) for i in range(len(links) - 1))
        for sites_in_case in sites:
            body = [[] for _ in links]
            for i, block in enumerate(sites_in_case):
                body[block].extend((lock, compare_exchanges[i % 2]))
            profile = comparison_input(links, layout, ("nominal", 100, 1.0))
            expected = analyze_natural_loops(*profile)
            analysis, unreachable, selected, rejected = probe.group(links, layout, body, profile)
            assert analysis == expected, (shape, analysis, expected)
            assert unreachable == set(range(len(links))) - set(dict(expected.dominators))
            assert (selected, rejected) == groups(expected, links, layout, body), (shape, sites_in_case, selected, rejected)
            totals.update(functions=1, candidate_sites=len(sites_in_case), selected_loops=len(selected),
                          duplicate_rejections=len(rejected), unreachable_blocks=len(unreachable))
            if selected or rejected:
                witnesses.append((shape, reverse_edges, reverse_layout, sites_in_case,
                                  sorted(selected.items()), sorted(rejected)))
    assert any(row[-1] for row in witnesses) and any(row[-2] for row in witnesses)
    digest = hashlib.sha256(json.dumps(witnesses, separators=(",", ":")).encode()).hexdigest()
    return dict(totals=dict(totals), selection_sha256=digest,
                examples=[row for row in witnesses if row[0] in ("one_latch", "two_inside_successors")])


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
