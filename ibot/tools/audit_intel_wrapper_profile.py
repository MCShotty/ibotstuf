"""Follow the solver wrapper's measured profile through native decoding, counting and function selection."""

import argparse
import gc
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE

from ibot.reference.function_boundaries import reconcile_function_extent
from ibot.reference.pe_switch_profile import exception_function_extents, extent_at
from .audit_intel_filtered_function_removal import FILTERED
from .audit_intel_function_boundary_reconciliation import RECONCILED
from .audit_intel_leaf_candidate_discovery import CALLER_SITE, START, decoded_transfers
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_leaf_profile_filter import ProfileFilter, measured_transfers, native_blocks
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_profiled_tail_layout import BEGIN, CHILD, CHILD_END, END
from .audit_intel_thunk_overlap import MARKED
from .audit_intel_unsafe_function_filter import UNSAFE_REMOVED
from .audit_package_ranges_to_edges import EXPAND


def decoded_call(probe, function, loaded, site=CALLER_SITE, callee=BEGIN):
    lo, hi = probe.get(function + 0x40, '2Q')
    matches = []
    for pos in range(lo, hi, 8):
        block, = probe.get(pos, 'Q')
        head, = probe.get(block, 'Q')
        node, = probe.get(head, 'Q')
        while node != head:
            inst, = probe.get(node + 0x10, 'Q')
            target, address, count = probe.get(inst + 0x48, '3Q')
            if address == loaded + site:
                assert target == loaded + callee and probe.get(inst + 0x88, 'I') == (6,)
                matches.append(count)
            node, = probe.get(node, 'Q')
    count, = matches
    return count


def later_filters(probe, loaded):
    options, = probe.get(probe.base + OPTIONS_GLOBAL, 'Q')
    off, = probe.get(options + 0x1C8, 'Q')
    on = probe.reserve(0x38)
    probe.put(on + 0x30, 'I', 1)
    probe.put(options + 0x238, '2Q', on, off)
    initial = {va - loaded: ptr for va, ptr in probe.read_index(FRAME + 0xC0)}
    lengths = {rva: probe.get(ptr + 8, 'Q')[0] for rva, ptr in initial.items()}
    targets = probe.keys(FRAME + 0x228, loaded)
    extents = probe.read_index(FRAME + 0x150)
    predicted = {}
    for rva, ptr in initial.items():
        call_flag, exclusion, preserve = probe.get(ptr + 0x9a, 'B4x2B')
        predicted[rva] = reconcile_function_extent(loaded + rva, lengths[rva], extents, probe.vm.mem_read,
                                                   call_flag=call_flag, exclusion=exclusion, preserve_size=preserve)
    probe.run(FILTERED, RECONCILED)
    assert all((probe.get(ptr + 8, 'Q')[0], probe.get(ptr + 0x9f, 'B')[0]) == predicted[rva]
               for rva, ptr in initial.items())
    removed = [rva for rva, ptr in initial.items() if probe.get(ptr + 0x9F, 'B')[0]]
    resized = [(rva, lengths[rva], probe.get(ptr + 8, 'Q')[0]) for rva, ptr in initial.items()
               if lengths[rva] != probe.get(ptr + 8, 'Q')[0]]
    expected = {rva: ptr for rva, ptr in initial.items() if rva not in removed}
    probe.run(RECONCILED, UNSAFE_REMOVED)
    assert {va - loaded: ptr for va, ptr in probe.read_index(FRAME + 0xC0)} == expected
    near = [rva for rva in expected if any(rva < target < rva + 5 for target in targets)]
    marked = {rva for rva, ptr in expected.items() if probe.get(ptr + 0x9E, 'B')[0]}
    probe.run(UNSAFE_REMOVED, MARKED)
    assert probe.get(FRAME + 0xDD8, 'Q') == (len(near),)
    assert {rva for rva, ptr in expected.items() if probe.get(ptr + 0x9E, 'B')[0]} == marked.union(near)
    assert {va - loaded: ptr for va, ptr in probe.read_index(FRAME + 0xC0)} == expected
    return dict(resized=resized, removed=removed, nearby_target=near, surviving=tuple(expected))


def replay(image, loaded, raw, extents, wrapper, branches, ranges, visits, steps, mode, outside):
    if mode in ('omit_distant_wrapper_calls', 'branches_only_omit_distant_calls'):
        branches = {key: n for key, n in branches.items() if key not in outside}
    if mode in ('branches_only', 'branches_only_omit_distant_calls'):
        ranges = ()
    probe = ProfileFilter(image)
    initial_entries = []

    def before_range_expansion(vm, pc, size, _):
        function = dict(probe.read_index(FRAME + 0xC0))[loaded + wrapper]
        blocks, _ = native_blocks(probe, function, loaded)
        initial_entries.append(blocks[0].initial_count)

    site = probe.base + EXPAND
    probe.vm.hook_add(UC_HOOK_CODE, before_range_expansion, begin=site, end=site)
    result = probe.apply(raw, loaded, extents, branches, ranges, visits, steps, bool(ranges), instruction_steps=True)
    initial_entry, = initial_entries
    function = dict(probe.read_index(FRAME + 0xC0))[loaded + wrapper]
    blocks, groups = native_blocks(probe, function, loaded)
    assert blocks[0].start == wrapper
    call_count = decoded_call(probe, function, loaded)
    assert call_count == visits[CALLER_SITE]
    max_count = max(b.initial_count for b in blocks)
    discrepancies = [(b.start - wrapper, b.initial_count, visits.get(b.start, 0)) for b in blocks
                     if b.initial_count != visits.get(b.start, 0)]
    missing = sum(abs(weight - steps.get((b.branch, dst), 0))
                  for b, group in zip(blocks, groups, strict=True)
                  for dst, weight in zip(b.successors, group, strict=True))
    if mode == 'complete':
        assert not discrepancies and not missing, (discrepancies, missing)
    later = later_filters(probe, loaded)
    assert wrapper in later['surviving'] and BEGIN in later['surviving'] and CHILD not in later['surviving']
    return dict(block_offsets=[b.start - wrapper for b in blocks], counts=[b.initial_count for b in blocks],
                edges=[[(dst - wrapper, n) for dst, n in zip(b.successors, group, strict=True)]
                       for b, group in zip(blocks, groups, strict=True)],
                initial_entry=initial_entry, entry=blocks[0].initial_count, call=call_count, maximum=max_count,
                hottest_offsets=[b.start - wrapper for b in blocks if b.initial_count == max_count],
                difference_from_visits=discrepancies, difference_from_edge_executions=missing,
                range_edge_writes=result['range_edge_writes'], after_frequency=result['retained_rvas'], later=later)


def compare(image):
    prior = json.loads((EVIDENCE / 'image-scoring-references.json').read_bytes())
    start, end = prior['scanner']['span']
    section = image.get_section_by_rva(BEGIN)
    all_extents = exception_function_extents(image, section)
    wrapper, wrapper_end = extent_at(all_extents, CALLER_SITE)
    assert start == START and wrapper_end == prior['scanner']['previous_end']
    extents = tuple((a, b) for a, b in all_extents if start <= a < end)
    raw = image.get_data(start, end - start)
    scopes = ((CHILD, CHILD_END), (BEGIN, END), (wrapper, wrapper_end))
    heads = {pc for pc in decoded_transfers(raw, start)[3] if any(a <= pc < b for a, b in scopes)}
    profiles = tuple(measured_transfers(image, raw, scopes, heads))
    outside = {(s, wrapper) for s in prior['wrapper_sites'] if s >= wrapper_end}
    results = []
    for loaded in BASES:
        cases = []
        for profile, previous in zip(profiles, prior['workloads'], strict=True):
            eighths, branches, ranges, visits, steps = profile
            assert (eighths, visits[wrapper], visits[BEGIN], visits[CHILD]) == (
                previous['eighths'], previous['wrapper_entries'], previous['caller_entries'], previous['scorer_entries'])
            assert [branches.get((s, wrapper), 0) for s in prior['wrapper_sites']] == previous['wrapper_callsite_visits']
            modes = {}
            for mode in ('complete', 'omit_distant_wrapper_calls', 'branches_only', 'branches_only_omit_distant_calls'):
                modes[mode] = replay(image, loaded, raw, extents, wrapper, branches, ranges, visits, steps, mode, outside)
                gc.collect()
            cases.append(dict(eighths=eighths, wrapper_intervals=[(a - wrapper, b - wrapper, n) for a, b, n in ranges
                                                                   if wrapper <= a < wrapper_end], modes=modes))
        results.append(cases)
    assert results[0] == results[1]
    return dict(sha256=REFERENCE_SHA256, loaded=BASES, wrapper=wrapper, call_rva=CALLER_SITE,
                source_span=(start, end), range_scopes=scopes, replays=sum(len(c['modes']) for run in results for c in run),
                cases=results[0],
                scope=['Direct branch records across the original wider slice and returns from three scoring functions',
                       'Source instruction visits and within-function transitions measured in a separate solver execution',
                       'Native section scanner, full function decoder, profile expansion and filtering through thunk overlap'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected reference DLL')
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[1])
    args.out.write_text(json.dumps(compare(image), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
