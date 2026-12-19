"""Compare Intel's repeated late block merges, linked code, and execution on profiled Windows PEs."""

import argparse
import gc
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn.x86_const import UC_X86_REG_R13, UC_X86_REG_RBX, UC_X86_REG_RDI

from ibot.reference.control_flow import Edge, EdgeKind
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.late_vector_screen import DEVECTOR, merge_pruned_blocks
from ibot.reference.x86_shortening import Instruction
from . import audit_intel_zlib_compilation as z
from .audit_intel_devector_merging import BEFORE_MERGE, BEFORE_ZERO_COMBINATION, MERGE_BLOCK, DevectorMergeProbe, graph_fixture
from .audit_intel_inline_policy_pe import compile_numerical_dll
from .audit_intel_late_vector_siblings import FIXTURE, MODULE, collect_profile, compare, result_bits
from .audit_intel_late_zero_motion import DE_END, DE_ENTRY
from .audit_intel_profiled_table_addressing import BASES
from .audit_package_mono_early_cfg import EarlyBlocks
from .llvm19_mc import build_encoder


class MergeTrace:
    def __init__(self, machine, image, owner, expected):
        self.cfg = EarlyBlocks(machine, image)
        self.owner, self.expected = owner, expected
        self.scans, self.pairs = [], []
        self.entry = self.finished = None
        machine.watch((DE_ENTRY, BEFORE_MERGE, MERGE_BLOCK, BEFORE_ZERO_COMBINATION, DE_END), self.observe)

    def snapshot(self):
        self.cfg.register_blocks()
        shot = self.cfg.snapshot()
        graph = shot['functions'][self.owner]
        pointers = {label: ptr for ptr, label in self.cfg.labels[self.owner].items()}
        blocks = {}
        for label, _, _, _, count, targets, weights, ids in graph[-1]:
            ptr = pointers[label]
            state, = self.cfg.machine.get(ptr + 0xb4, 'i')
            fragment, = self.cfg.machine.get(ptr + 0xbc, 'I')
            blocks[label] = dict(samples=count, state=state, fragment=fragment,
                                 edges=[(dst, *pair) for dst, pair in zip(targets, weights, strict=True)],
                                 code=[shot['forms'][i] for i in ids])
        return graph[-2], blocks

    def observe(self, vm, pc, size, site):
        if site == DE_ENTRY:
            self.entry = self.snapshot()
        elif site == DE_END:
            self.end = self.snapshot()
        elif vm.reg_read(UC_X86_REG_R13) == self.cfg.functions[self.owner]:
            if site == BEFORE_MERGE:
                self.scans.append(self.snapshot())
            elif site == MERGE_BLOCK:
                labels = self.cfg.labels[self.owner]
                self.pairs.append((labels[vm.reg_read(UC_X86_REG_RDI)], labels[vm.reg_read(UC_X86_REG_RBX)]))
            else:
                self.finished = self.snapshot()

    def check(self, folder, mapped, exports, output, linked, entries, base, specialized, decisions):
        assert len(self.pairs) == self.expected
        predicted = [pair for item in decisions.get(DEVECTOR, []) for pair in item.get('merged_blocks', [])]
        assert len(predicted) == self.expected
        assert all(b['state'] == -2 for b in self.entry[1].values())
        records = []
        if self.expected:
            assert len(self.scans) == self.expected + 1 and self.scans[-1] == self.finished
            cut, = (item['cut_edges'][0] for item in decisions[DEVECTOR] if 'cut_edges' in item)
            assert all(guard == cut[0] for guard, _ in predicted) and predicted[0][1] == cut[2]
            for (predecessor, target), (before_order, before), (after_order, after) in zip(
                    self.pairs, self.scans[:-1], self.scans[1:], strict=True):
                guard, setup = before[predecessor], before[target]
                (_, samples, misses), = guard['edges']
                assert guard['edges'][0][0] == target and guard['state'] == setup['state']
                (destination, _, _), = setup['edges']
                assert after[predecessor] == dict(guard, code=guard['code'] + setup['code'],
                                                   edges=[(destination, samples, misses)])
                assert after_order == [b for b in before_order if b != target]
                assert list(after) == [b for b in before if b != target]
                assert all(before[b] == after[b] for b in after if b != predecessor)
                records.append(dict(predecessor=predecessor, consumed=target, destination=destination,
                                    kept_edge_words=[samples, misses], consumed_edge_words=setup['edges'][0][1:],
                                    exception_state=guard['state'], kept_block_samples=guard['samples'],
                                    copied_opcodes=[op for op, _, _ in setup['code']],
                                    predecessor_opcodes_after=[op for op, _, _ in after[predecessor]['code']],
                                    layout_after=after_order))
            guard = self.pairs[0][0]
            assert all(pred == guard for pred, _ in self.pairs)
            assert self.end == self.finished
        else:
            assert not self.scans and self.finished is None and self.entry == self.end
        return dict(merging=dict(entry_layout=self.entry[0], layout_after_cold_retirement=self.scans[0][0]
                                 if self.scans else None, native_merges=records, final_layout=self.end[0]))


def state_and_profile_controls(vendor):
    """Run the same decoded merger against original code with distinct state and profile words."""
    native = DevectorMergeProbe(vendor)
    links = ((2,), (3,), (1,), (4,), ())
    counts, rows, edges = graph_fixture(native, links, extreme_counts=True)
    cases = (
        ('uniform', (-2,) * 5, (0, 1, 2, 3, 4), 0, None),
        ('state_boundary', (7, 8, 7, 8, 8), (0, 1, 2, 3, 4), 0, None),
        ('every_state_differs_from_predecessor', (7, 7, 8, 8, 7), (0, 1, 2, 3, 4), 0, None),
        ('reversed_owned_order_across_fragments', (7,) * 5, (0, 3, 2, 1, 4), 2, None),
        ('anchored_target', (7,) * 5, (0, 1, 2, 3, 4), 0, 2),
    )
    results = {}
    def instruction(row):
        return Instruction(row.opcode, row.flags, row.location, row.operands)

    for name, states, order, boundary, anchor in cases:
        blocks = tuple(DecodedBlock(i, tuple(map(instruction, rows[i])), counts[i],
                                    tuple(Edge(dst, EdgeKind.JUMP, n, m) for dst, n, m in edges[i]),
                                    exception_state=states[i]) for i in order)
        anchors = frozenset() if anchor is None else frozenset((anchor,))
        fn = DecodedFunction(0, blocks, tuple(range(len(blocks))), counts[0], anchors)
        predicted, joins = merge_pruned_blocks(fn)
        observed, physical, retired = native.from_post_pruning(counts, rows, edges, order, dict(enumerate(states)),
                                                              boundary, anchor, spare=0)
        assert joins == native.merges and predicted.layout == physical
        assert tuple(b.label for b in predicted.blocks) == tuple(observed)
        assert tuple(target for _, target in joins if target not in anchors) == retired
        incoming = {label: sorted(b.label for b in predicted.blocks if any(e.target == label for e in b.successors))
                    for label in observed}
        for b in predicted.blocks:
            count, state, fragment, code, targets, predecessors = observed[b.label]
            assert (b.count, b.exception_state, b.code) == (count, state, tuple(map(instruction, code)))
            assert fragment == int(0 < boundary <= b.label)
            assert [(e.target, e.samples, e.misses) for e in b.successors] == list(targets)
            assert incoming[b.label] == list(predecessors)
        stale = [[b.label, target] for b in predicted.blocks for row in b.code
                 for kind, target in row.operands if kind == 5 and target in retired]
        results[name] = dict(merges=joins, retired=retired, layout=physical, states=states, owned_order=order,
                             initially_distinct_edges=edges, remaining_edges={i: row[4] for i, row in observed.items()},
                             anchored=anchor, fragment_boundary=boundary, retained_branch_references=stale)
    assert not results['every_state_differs_from_predecessor']['merges']
    assert results['uniform']['retained_branch_references']
    assert 2 not in results['anchored_target']['retired'] and any(t == 2 for _, t in results['anchored_target']['merges'])
    return results


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    controls = state_and_profile_controls(vendor)
    scenarios = (
        ('single', 1, 3000, 0, True, 1),
        ('cascade', 2, 3000, 0, True, 2),
        ('separate_callee', 2, 3000, 0, False, 2),
        ('at_threshold', 2, 2500, 0, True, 2),
        ('below_threshold', 2, 2499, 0, True, 0),
        ('one_packed_call', 2, 3000, 1, True, 0),
    )
    results, modules, profiles = {}, {}, {}
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        tool = build_encoder(folder)
        for name, setup, total, packed, inline, joins in scenarios:
            if setup not in modules:
                modules[setup] = compile_numerical_dll(folder, cc, MODULE, FIXTURE, '', preferred_base=BASES[0],
                                                       flags=(f'-DSETUP_BLOCKS={setup}',))
            bundle = modules[setup]
            _, raw, _, exports = bundle
            key = setup, total, packed
            if key not in profiles:
                profiles[key] = collect_profile(folder, raw, exports['driver'], total, packed,
                                                lambda n: result_bits(3, False, n, True))
            wire, measured = profiles[key]
            owner = exports['driver' if inline else 'kernel']
            records = []
            for base in BASES:
                records.append(compare(folder, vendor, bundle, wire, tool, base, (DEVECTOR,), inline,
                                       expect_pair=int(bool(joins)), expect_cut=int(bool(joins)), inner=3, unequal=False,
                                       observe=lambda p, v: MergeTrace(p, v, owner, joins)))
                gc.collect()
            assert records[0] == records[1]
            results[name] = dict(module_sha256=z.sha(raw), measured=measured, **records[0])
    return dict(dll_sha256=z.REFERENCE_SHA256, load_addresses=BASES, decoded_controls=controls, scenarios=results)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, sort_keys=True) + '\n')
