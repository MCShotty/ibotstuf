"""Follow Intel's promotion block attributes through inlining, layout, loop dispatch and splitting."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.block_order import precise_tsp_order
from ibot.reference.control_flow import Block, Edge, EdgeKind, Graph
from . import audit_intel_inline_late_cfg as branches, audit_intel_inline_profile_layout as layout
from .audit_intel_decoded_call_promotion import compare as compare_selection
from .audit_intel_decoded_promotion_guards import GuardReplay
from .audit_intel_early_cfg import NativeEarlyCFG
from .audit_intel_false_dep_loop_dispatch import run_dispatch
from .audit_intel_guard_address_annotation import GuardAnnotationProbe
from .audit_intel_icp_profile_matching import FUNCTION_ADDRESS
from .audit_intel_icp_source_rewrite import BLOCK, BLOCK_VECTOR
from .audit_intel_inline_multiblock import NativeInlineBlocks
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profiled_scalar_split import ProfiledSplitProbe
from .audit_intel_promoted_call_inlining import PromotedInliningProbe
from .audit_intel_promotion_guard_execution import TARGETS
from .audit_intel_x86_shortening import map_ranges


FORMS = ("ffd0", "41ffd2", "ff5020", "ff9090000000")
RANGES = {
    "promotion_block_constructor": (0x358F7F, 0x359062),
    "protect_entry_before_split": (0x37A3A6, 0x37A3E1),
    "assign_zero_count_to_cold_fragment": (0x37BD50, 0x37BD81),
    "restore_protected_block_to_hot": (0x37A4C0, 0x37A4DA),
}


def materialized_headers(rewriter):
    start, end = rewriter.get(BLOCK_VECTOR, "2Q")
    blocks = (BLOCK, *rewriter.get(start, f"{(end - start) // 8}Q"))
    headers = tuple(rewriter.get(b + 0xBC, "I2B") for b in blocks)
    assert all(header == (0, 1, 1) for header in headers[1:])
    return headers


class PromotedLayoutProbe(PromotedInliningProbe):
    fill = layout.InlineProfileLayoutProbe.fill
    vector = NativeInlineBlocks.pointer_vector

    def __init__(self, image, headers):
        super().__init__(image)
        self.headers = headers
        NativeEarlyCFG.install_early_cfg(self, image)
        map_ranges(self.machine, image, (*layout.RANGES.values(), *layout.SUPPORT, *branches.RANGES.values()),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((layout.SMALL_TSP_TABLE, layout.SMALL_TSP_TABLE + 16),
                                         (0x1753EF8, 0x1753EFC), (0x39DF10, 0x39DF50)), UC_PROT_READ, reuse_pages=True)
        for flag in (*branches.MODE_FLAGS, layout.BLOCK_MODE, layout.SMALL_THRESHOLD, layout.BRANCH_CLUSTERS,
                     layout.REORDER_DIAGNOSTICS):
            if not any(lo <= flag <= hi for lo, hi, _ in self.machine.mem_regions()):
                self.machine.mem_map(flag & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
        self.put(layout.SMALL_TSP_TABLE, "2Q", layout.SOLVE, layout.RELEASE)
        self.put(layout.BLOCK_MODE, "B", layout.DEFAULT_BLOCK_MODE)
        self.put(layout.SMALL_THRESHOLD, "I", layout.DEFAULT_SMALL_THRESHOLD)
        self.put(layout.BRANCH_CLUSTERS, "B", 0)
        self.put(layout.REORDER_DIAGNOSTICS, "I", 0)
        for slot, method in branches.BUILDER_METHODS.items():
            self.put(slot, "Q", method)

    def setup(self, builder, built, rewritten, repair, admitted, top_down):
        result, blocks, symbols, helpers = super().setup(builder, built, rewritten, repair, admitted, top_down)
        for group, block in zip((0, *repair.inserted_blocks), blocks, strict=True):
            self.put(block + 0xBC, "I2B", *self.headers[group])
        return result, blocks, symbols, helpers

    def order_caller(self, symbols):
        owner = self.functions[0]
        owned = self.vector(owner + 0x3E0)
        assert owned == self.vector(owner + 0x410)
        before = self.describe_graph(owned, symbols)
        graph = Graph(0, tuple(Block(i, successors=tuple(Edge(dst, EdgeKind.TAKEN, hits, misses)
                                                         for dst, hits, misses in edges))
                               for i, (_, _, edges, _) in enumerate(before)))
        callback, stats = self.reserve(0x20), self.reserve(8)
        self.put(callback, "2Q", self.context, stats)
        self.call(layout.REORDER, ((x86.UC_X86_REG_RCX, callback), (x86.UC_X86_REG_RDX, owner)), count=500_000)
        order = tuple(owned.index(b) for b in self.vector(owner + 0x410))
        assert order == precise_tsp_order(graph) and self.describe_graph(owned, symbols) == before
        assert self.get(stats, "Q") == (int(order != tuple(range(len(owned)))),)
        return order


def run_case(image, decoded, builder, built, rewritten, repair, admitted, headers, relative):
    probe = PromotedLayoutProbe(image, headers)
    graph, _, _, symbols = probe.run_promoted(builder, built, rewritten, repair, admitted, False)
    caller = probe.functions[0]
    source_symbols = {sym: TARGETS[row.symbol] for sym, row in zip(symbols[1:], admitted, strict=True)}
    owners = {probe.get(owner - 8, "Q")[0]: owner for owner in probe.functions}
    assert tuple(owners) == (FUNCTION_ADDRESS, *(BASES[0] + rva for rva in source_symbols.values()))
    order = probe.order_caller(symbols)
    original = probe.vector(caller + 0x3E0)
    observed_headers = tuple(probe.get(b + 0xBC, "I2B") for b in original)
    assert observed_headers == tuple(headers[g] for g in (0, *repair.inserted_blocks))
    dispatch = run_dispatch(probe, image, probe.context, owners)
    assert dispatch["forests"] == [(fn, []) for fn in sorted(owners)] and not dispatch["reached_graph"]
    assert probe.describe_graph(original, symbols) == graph
    split = ProfiledSplitProbe(image)
    split.import_functions(probe, owners, extra_regions=())
    results = {fn: split.run(fn) for fn in owners}
    trial = results[FUNCTION_ADDRESS]
    fallback, = (i for i, (_, code, _, _) in enumerate(graph) if any(r.opcode in ("CALL64r", "CALL64m") for r in code))
    return probe, split, source_symbols, dict(
        source_call_offset=decoded.address - FUNCTION_ADDRESS, relative=relative,
        target_rvas=list(source_symbols.values()), block_counts=[r[0] for r in graph],
        block_edges=[r[2] for r in graph], materialized_headers=observed_headers,
        block_order=order, loop_forests=dispatch["forests"], fallback=fallback,
        fallback_count=graph[fallback][0], fallback_fragment=dict(zip(trial["final_order"], trial["final_fragments"]))[fallback],
        caller_split=trial, leaf_measurements=[len(results[fn]["measured"]) for fn in tuple(owners)[1:]],
    )


def visit_cases(image, visitor, *, controls):
    selected = set()
    form = None

    def rewritten(decoded, builder, built, code, repair, admitted, relative):
        headers = materialized_headers(guard.rewriter)
        modes = (True, False) if controls and len(admitted) == 2 and form == FORMS[0] else (True,)
        for preserve in modes:
            used = headers if preserve else tuple((fragment, 0, valid) for fragment, _, valid in headers)
            probe, split, symbols, record = run_case(image, decoded, builder, built, code, repair, admitted, used, relative)
            record.update(source_bytes=form, preserved_eligibility=preserve)
            visitor(decoded, probe, split, symbols, record)
            del probe, split
            gc.collect()

    guard = GuardReplay(image, builder=GuardAnnotationProbe(image), on_rewrite=rewritten, continuation_profile=None)

    def choose(decoded, opcode, operands, count, candidates, admitted):
        if decoded.address != FUNCTION_ADDRESS + 3 or count != 100 or any(not row.symbol for row in admitted):
            return
        key = (form, count, tuple((r.symbol, r.count, r.misses) for r in candidates))
        if key in selected:
            return
        selected.add(key)
        guard.replay(decoded, opcode, operands, count, candidates, admitted)

    for form in FORMS:
        compare_selection(image, forms=(form,), on_selection=choose)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, operands in ((0x35904C, "word ptr [r14 + 0xc0], 0x101"), (0x37A3A9, "byte ptr [rax + 0xc0], r12b"),
                           (0x37BD6D, "dword ptr [rax + 0xbc], 1"), (0x37A4CB, "dword ptr [rax + 0xbc], edx")):
        assert instructions[site].op_str == operands
    cases, totals = [], Counter()

    def collect(_decoded, _probe, _split, _symbols, case):
        cases.append(case)
        measured = case["caller_split"]["measured"]
        if case["preserved_eligibility"]:
            assert len(measured) == (2 if case["fallback_count"] == 0 else 1)
            if len(measured) == 2:
                proposal = dict(zip(measured[1]["block_order"], measured[1]["fragments"], strict=True))
                assert {i for i, tag in proposal.items() if tag} == {case["fallback"]}
            assert case["fallback_fragment"] == int(case["caller_split"]["retained"])
            totals.update(native_cases=1, one_target=len(case["target_rvas"]) == 1,
                          two_targets=len(case["target_rvas"]) == 2, fallback_split_trials=len(measured) == 2,
                          fallback_split_kept=bool(case["fallback_fragment"]), fallback_split_reverted=len(measured) == 2
                          and not case["fallback_fragment"], native_function_visits=len(case["loop_forests"]))
        else:
            assert len(measured) == 1 and not case["fallback_count"] and not case["fallback_fragment"]
            totals["cleared_flag_controls"] += 1

    visit_cases(image, collect, controls=True)
    assert all(totals[k] for k in ("one_target", "two_targets", "fallback_split_kept", "fallback_split_reverted",
                                   "cleared_flag_controls"))
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, fixtures=[
        "decoded register and memory calls, original profile counts and three private leaf definitions",
        "fragment fields read from Intel's promotion block vector before copying to the inliner",
        "zeroed source entry header and independently cleared eligibility controls",
        "acyclic functions, native block ordering and dependency dispatch before native object-file split trials",
    ], totals=dict(totals), cases=cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
