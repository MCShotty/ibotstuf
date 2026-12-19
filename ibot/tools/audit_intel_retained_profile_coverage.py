"""Replay Intel's profile importer as fallthrough coverage expands across the retained solver functions."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE

from .audit_intel_ext_tsp_layout import ExtTSPLayoutProbe
from .audit_intel_leaf_candidate_discovery import decoded_transfers
from .audit_intel_leaf_profile_filter import ProfileFilter, measured_transfers, native_blocks
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE, solver_workloads
from .audit_intel_retained_module_inlining import BEGIN, FRAME, exception_function_extents, later_filters


WITNESS = (0x86d134, 0x86d145, 0x86d1f8, 0x86d219, 0x86d21f)


def measure_intervals(image, raw, start, scopes):
    """Observe contiguous instruction intervals, including reentry after code outside the measured routines."""
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    instructions = {}
    for ins in decoder.disasm(raw, start):
        owner = next((a for a, b in scopes if a <= ins.address < b), None)
        if owner is None:
            continue
        unconditional = ins.group(capstone.CS_GRP_CALL) or ins.group(capstone.CS_GRP_RET) or ins.id == capstone.x86.X86_INS_JMP
        instructions[ins.address] = owner, ins.size, unconditional, ins.group(capstone.CS_GRP_JUMP)
    solver = ExtTSPLayoutProbe(image)
    intervals, incoming, visits = Counter(), Counter(), Counter()
    first, previous_pc, previous = None, None, None

    def step(vm, pc, size, data):
        nonlocal first, previous_pc, previous
        current = instructions.get(pc)
        if previous is not None:
            owner, width, unconditional, jump = previous
            sequential = pc == previous_pc + width
            if unconditional or (jump and not sequential) or current is None or current[0] != owner:
                assert first is not None and first <= previous_pc and instructions[first][0] == owner
                intervals[first, previous_pc] += 1
                first = None
            else:
                assert sequential
        if current is not None:
            assert current[1] == size
            if first is None:
                first = pc
                if previous is None and previous_pc is not None:
                    incoming[previous_pc, pc] += 1
            visits[pc] += 1
        previous, previous_pc = current, pc

    solver.machine.hook_add(UC_HOOK_CODE, step)
    for eighths in solver_workloads(image, solver):
        assert first is None and previous is None
        yield eighths, tuple(sorted((a, b, n) for (a, b), n in intervals.items())), dict(incoming), dict(visits)
        intervals.clear()
        incoming.clear()
        visits.clear()
        previous_pc = None


def import_profile(image, raw, base, extents, branches, intervals, visits, steps, *, save_graph, probe=None):
    if probe is None:
        probe = ProfileFilter(image)
    result = probe.apply(raw, base, extents, branches, intervals, visits, steps, True, instruction_steps=True)
    kept = later_filters(probe, base)['surviving']
    assert tuple(result['retained_rvas']) == tuple(kept)
    missing, different, edge_errors, examples, functions = [], [], [], {}, {}
    blocks_total = edges_total = 0
    for va, ptr in probe.read_index(FRAME + 0xc0):
        rva = va - base
        blocks, weights = native_blocks(probe, ptr, base)
        rows = []
        for block, group in zip(blocks, weights, strict=True):
            count, actual = block.initial_count, visits.get(block.start, 0)
            blocks_total += 1
            if count != actual:
                different.append((block.start, count, actual))
                if count == 0:
                    missing.append(actual)
            if block.start in WITNESS:
                examples[block.start] = (count, actual)
            for dest, n in zip(block.successors, group, strict=True):
                edges_total += 1
                observed = steps.get((block.branch, dest), 0)
                if n != observed:
                    edge_errors.append((block.branch, dest, n, observed))
            if save_graph:
                rows.append((block.start, block.end, block.branch, block.successors, count, group, actual))
        if save_graph:
            functions[rva] = dict(size=probe.get(ptr + 8, 'Q')[0], blocks=rows)
    assert tuple(kept) == tuple(va - base for va, _ in probe.read_index(FRAME + 0xc0))
    summary = dict(retained=kept, branch_pairs=len(branches), branch_records=sum(branches.values()), interval_pairs=len(intervals),
                   interval_records=sum(n for _, _, n in intervals), written_edge_executions=result['range_edge_executions'],
                   blocks=blocks_total, edges=edges_total, different_block_counts=len(different), different_edge_counts=len(edge_errors),
                   executed_blocks_with_zero_count=len(missing), visits_in_zero_count_blocks=sum(missing), witness=examples)
    if save_graph:
        summary.update(block_differences=different, edge_differences=edge_errors, functions=functions)
    del probe
    gc.collect()
    return summary


def compare(image):
    previous = json.loads((EVIDENCE / 'wrapper-profile.json').read_bytes())
    source = json.loads((EVIDENCE / 'retained-module-inlining.json').read_bytes())
    origins = json.loads((EVIDENCE / 'retained-jump-origins.json').read_bytes())
    assert source['sha256'] == previous['sha256'] == origins['sha256'] == REFERENCE_SHA256
    base = previous['loaded'][0]
    start, end = previous['source_span']
    raw = image.get_data(start, end - start)
    extents = [(a, b) for a, b in exception_function_extents(image, image.get_section_by_rva(BEGIN)) if start <= a < end]
    limited = [tuple(row) for row in previous['range_scopes']]
    scopes = sorted(set(limited) | {(int(k), v['end_rva']) for k, v in source['source'].items()})
    pcs = decoded_transfers(raw, start)[3]
    def heads(regions):
        return {pc for pc in pcs if any(a <= pc < b for a, b in regions)}
    archived = measured_transfers(image, raw, limited, heads(limited))
    widened = measured_transfers(image, raw, scopes, heads(scopes))
    continuous = measure_intervals(image, raw, start, scopes)
    cases = []
    for old, wide, straight, original, placement in zip(archived, widened, continuous, previous['cases'], origins['cases'], strict=True):
        e, old_branches, old_ranges, _, _ = old
        _, wide_branches, wide_ranges, visits, steps = wide
        _, complete_ranges, incoming, checked_visits = straight
        assert e == wide[0] == straight[0] == original['eighths'] == placement['layout_eighths'] and visits == checked_visits
        limited_ranges = tuple(r for r in wide_ranges if any(a <= r[0] < b for a, b in limited))
        assert limited_ranges == old_ranges
        full_branches = dict(wide_branches)
        for edge, n in incoming.items():
            if edge in full_branches:
                assert full_branches[edge] == n
            full_branches[edge] = n
        variants = (
            ('archived', old_branches, old_ranges),
            ('wider_returns', wide_branches, old_ranges),
            ('wider_intervals', wide_branches, wide_ranges),
            ('all_interval_starts', wide_branches, complete_ranges),
            ('with_incoming', full_branches, complete_ranges),
        )
        results = {name: import_profile(image, raw, base, extents, br, intervals, visits, steps, save_graph=name == 'with_incoming')
                   for name, br, intervals in variants}
        baseline = results['archived']
        assert list(baseline['retained']) == original['modes']['complete']['later']['surviving']
        for sample in placement['added_edges']:
            for side in ('source', 'target'):
                label = sample[side]
                if label in baseline['witness']:
                    assert baseline['witness'][label] == (sample['profile_' + side + '_count'], sample['actual_' + side + '_visits'])
        cases.append(dict(eighths=e, incoming_pairs=[(*edge, n) for edge, n in sorted(incoming.items()) if edge not in wide_branches],
                          variants=results))
    return dict(sha256=REFERENCE_SHA256, base=base, source_span=(start, end), archived_scopes=limited, expanded_scopes=scopes,
                block_fields=['start', 'end', 'branch', 'successors', 'profile_count', 'successor_weights', 'actual_visits'], cases=cases,
                scope=['Five real executions of the packaged solver. Archived bounded interval inputs are verified against earlier checkpoints',
                       'The ten-routine scope contains the nine previously retained functions and the separately entered scoring code',
                       'The continuous instruction walk restarts a range whenever execution enters a measured routine from outside the scope',
                       'The final input also includes observed outside-to-inside transitions. External helpers belong to the same solver CPU fixture',
                       'Original Intel importer, range expansion, frequency filtering and retained block and successor counts. No hardware LBR sampling'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    raw = args.dll.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    image = pefile.PE(data=raw, fast_load=True)
    image.parse_data_directories(directories=[1])
    result = compare(image)
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
