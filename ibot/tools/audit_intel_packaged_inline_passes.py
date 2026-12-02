"""Run Intel's misprediction and false-dependency workers between inlining, ordering and splitting."""

import argparse
import gc
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as reg

from ibot.reference.decoded_split import plan_decoded_split
from ibot.reference.inline_module import DirectTarget, inline_decoded_calls
from ibot.reference.loop_analysis import analyze_natural_loops
from ibot.reference.mispredict import DEFAULT_OPTIONS, branch_is_eligible
from .audit_intel_false_dep_loop_dispatch import run_dispatch
from .audit_intel_inline_multiblock import NativeInlineBlocks
from .audit_intel_mispredict_admission import BRANCH_GATE, FUNCTION_FILTER
from .audit_intel_packaged_inline_split import InlinedBlockLayout, SourceBlocks, SplitBytes, check_trial
from .audit_intel_packaged_tail_inlining import decoded_pair, graph_rows, instruction_descriptor, measured_profiles, read_pair
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_profiled_mispredict_branches import REGION_CALL
from .audit_intel_profiled_mispredict_regions import FINISHED, ProfiledRegionProbe
from .audit_intel_profiled_region_conversion import RANGES as CONVERSION_RANGES
from .audit_intel_profiled_region_image import finish_driver
from .audit_intel_profiled_scalar_split import copy_data
from .audit_intel_profiled_tail_layout import BEGIN, CHILD
from .audit_intel_profiled_tail_order import RVAS
from .audit_intel_x86_emission import EMIT_CONTEXT
from .audit_intel_x86_shortening import MC_INFO, map_ranges
from .llvm19_mc import build_encoder


class DecodedSource(SourceBlocks):
    def setup_function(self, owner, labels, count, quality):
        blocks = super().setup_function(owner, labels, count, quality)
        self.put(owner + 0x2B, 'B', 2)
        return blocks


class PackagedMispredict(ProfiledRegionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (CONVERSION_RANGES['driver_after_building_regions'],),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def adopt(self, inliner):
        copy_data(self, inliner, inliner.heap_base, inliner.heap_cursor - inliner.heap_base)
        self.heap_cursor, self.allocations = inliner.heap_cursor, dict(inliner.allocations)
        self.context, self.functions = inliner.context, inliner.functions
        self.put(self.context + 0x3C8, 'Q', MC_INFO)
        self.put(self.context + 0x3F0, 'Q', self.register_info)
        self.put(EMIT_CONTEXT + 0xB8, 'Q', inliner.get(EMIT_CONTEXT + 0xB8, 'Q')[0])
        self.public = tuple(self.get(self.vector(o + 0x3E0)[0] + 0x70, 'Q')[0] for o in self.functions)
        self.call_symbol = self.public[RVAS.index(CHILD)]

    def run_function(self, owner):
        assert self.call(FUNCTION_FILTER, ((reg.UC_X86_REG_RDX, owner),)) & 0xff
        owned = self.vector(owner + 0x3E0)
        before = NativeInlineBlocks.describe_graph(self, owned, self.public)
        indexed = {block: i for i, block in enumerate(owned)}
        visited, candidates = [], []

        def observe(vm, site, size, data):
            if site == BRANCH_GATE:
                pointer, = self.get(vm.reg_read(reg.UC_X86_REG_RBX), 'Q')
                visited.append(indexed[pointer])
            else:
                candidates.append(indexed[vm.reg_read(reg.UC_X86_REG_RDX)])

        hooks = [self.machine.hook_add(UC_HOOK_CODE, observe, begin=site, end=site) for site in (BRANCH_GATE, REGION_CALL)]
        self.machine.ctl_flush_tb()
        selection = self.regions(owner, DEFAULT_OPTIONS.max_region_instructions, DEFAULT_OPTIONS.max_region_blocks)
        for hook in hooks:
            self.machine.hook_del(hook)
        assert visited == list(range(len(owned)))
        conditional = [i for i, (_, rows, _, _) in enumerate(before) if rows[-1].opcode.startswith('JCC_')]
        predicted = []
        for i in conditional:
            count, _, edges, _ = before[i]
            first, second = edges
            if branch_is_eligible(len(edges), True, count, first[1], second[1], first[2]):
                predicted.append(i)
        assert candidates == predicted and selection['regions'] == 0
        assert all(join is None for join in selection['joins']) and len(selection['joins']) == len(candidates)
        counters = finish_driver(self, dict(selected_for_rewrite=False, installed=False), start=FINISHED)
        assert counters['region_and_function_counters'] == (0, 0)
        assert NativeInlineBlocks.describe_graph(self, self.vector(owner + 0x3E0), self.public) == before
        return dict(blocks=len(owned), conditional_blocks=conditional, maximum_block_count=max(b[0] for b in before),
                    candidates=candidates, candidate_joins=selection['joins'], converted=0)


def threshold_controls(probe, source, owner):
    results = []
    for scale, misses in ((200, 9999), (200, 10000), (285, 10031), (285, 10032)):
        probe.adopt(source)
        entry, = probe.get(owner + 0x1A8, 'Q')
        probe.put(owner + 0x1A8, 'Q', entry * scale)
        blocks = probe.vector(owner + 0x3E0)
        for block in blocks:
            count, = probe.get(block + 0x98, 'Q')
            probe.put(block + 0x98, 'Q', count * scale)
            edges, length = probe.get(block + 0x38, 'QI')
            for i in range(length):
                at = edges + 16 * i
                hits, old_misses = probe.get(at, '2Q')
                assert old_misses == 0
                new_misses = misses if block == blocks[0] and i == 0 else 0
                assert new_misses <= hits * scale
                probe.put(at, '2Q', hits * scale, new_misses)
        result = probe.run_function(owner)
        expected = misses >= 10000 and misses * 20 >= entry * scale
        assert result['candidates'] == ([0] if expected else [])
        results.append(dict(scale=scale, entries=entry * scale, first_edge_misses=misses, **result))
    return results


def compare(image, tool):
    inliner, predict, layout = DecodedSource(image), PackagedMispredict(image), InlinedBlockLayout(image)
    source = read_pair(image, tool, inliner.opcodes)
    tagged = {b.rows[-1].address for b in source[BEGIN] if b.tail_target is not None}
    describe = instruction_descriptor(image, source)
    fixed = {r.address: r.encoded for blocks in source.values() for b in blocks for r in b.rows}
    receipt = json.loads((EVIDENCE / 'packaged-inline-split.json').read_bytes())
    assert receipt['sha256'] == REFERENCE_SHA256
    prior = {(row['taken_eighths'], row['function_rva']): row for row in receipt['cases']}
    cases, controls = [], []
    for eighths, visits, arcs in measured_profiles(image, source):
        graphs = inliner.run_pair(source, visits, arcs, tagged)
        owners = dict(zip(RVAS, inliner.functions, strict=True))
        module = inline_decoded_calls(decoded_pair(image, source, visits, arcs, tagged),
                                      {rva: DirectTarget(rva) for rva in RVAS}, describe)
        assert all(graph_rows(module.functions[rva]) == graphs[rva] for rva in RVAS)
        predict.adopt(inliner)
        decisions = {rva: predict.run_function(owner) for rva, owner in owners.items()}
        layout.adopt(predict)
        ordered = {rva: layout.order(owner, graphs[rva], module.functions[rva], describe) for rva, owner in owners.items()}
        before = {rva: layout.vector(owner + 0x410) for rva, owner in owners.items()}
        dispatch = run_dispatch(layout, image, layout.context, owners)
        for rva, roots in dispatch['forests']:
            fn = ordered[rva]
            analysis = analyze_natural_loops(fn.control_flow(), {b.label: b.count for b in fn.blocks}, fn.count, fn.profile_quality)
            assert list(analysis.roots) == roots == []
        assert all(not dispatch[k] for k in ('dispatched', 'visited', 'passed_profile', 'scanned', 'reached_graph'))
        assert all(layout.describe_graph(layout.vector(owner + 0x3E0), ()) == graphs[rva]
                   and layout.vector(owner + 0x410) == before[rva] for rva, owner in owners.items())
        split = SplitBytes(image)
        split.import_functions(layout, owners, extra_regions=())
        for rva, fn in ordered.items():
            plan = plan_decoded_split(fn, lambda row: describe(row).size, splittable=fn.layout)
            now = split.run(rva)
            old = prior[eighths, rva]
            assert now['final_order'] == old['block_order'] and list(plan.fragments) == list(now['final_fragments']) == old['fragments']
            assert plan.retained == now['retained'] == old['retained']
            trials = [check_trial(rva, fn, estimate, emitted, fixed)
                      for estimate, emitted in zip(plan.measurements, now['measured'], strict=True)]
            assert json.loads(json.dumps(trials)) == old['trials']
            cases.append(dict(taken_eighths=eighths, function_rva=rva, misprediction=decisions[rva], loop_roots=0,
                              split_retained=plan.retained, trial_section_sha256=[t['section_sha256'] for t in trials]))
        del split
        gc.collect()
        if eighths == 7:
            controls = threshold_controls(predict, inliner, owners[BEGIN])
    return dict(sha256=REFERENCE_SHA256, cases=cases, modeled_caller_branch_controls=controls,
                scope=['Two admitted packaged functions with measured execution counts and zero input misprediction counts',
                       'Complete per-function misprediction worker, default block ordering, module-wide false-dependency loop '
                       'dispatch and split workers on live post-inline objects',
                       'Controls scale the seventh-eighths caller profile and set misses only on the first taken edge',
                       'All split bytes and relocations compared to checkpoint 591 after both intervening workers'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected reference DLL')
    with TemporaryDirectory() as temp:
        result = compare(pefile.PE(data=data, fast_load=True), build_encoder(Path(temp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
