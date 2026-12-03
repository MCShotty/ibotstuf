"""Compile the expanded-profile solver functions through Intel's default layout and measure the linked code."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.decoded_profile_counts import CountBlock
from .audit_intel_retained_branch_traffic import BranchTraffic
from .audit_intel_retained_execution import DEFAULT_PARAMETERS, EVIDENCE, ExecutionProbe, REFERENCE_SHA256, call_returns, solver_inputs
from .audit_intel_retained_linked_sections import compare as link_region
from .llvm19_mc import build_encoder


def coverage_modules(coverage, source):
    profiles = []
    for case in coverage['cases']:
        full = case['variants']['with_incoming']
        module = {}
        for rva in full['retained']:
            fn = full['functions'][str(rva)]
            assert fn['size'] == source['source'][str(rva)]['end_rva'] - rva
            blocks, weights = [], []
            for start, end, branch, successors, count, group, _ in fn['blocks']:
                blocks.append(CountBlock(start, end, branch, tuple(successors), count))
                weights.append(tuple(group))
            module[rva] = fn['size'], tuple(blocks), tuple(weights)
        profiles.append((case['eighths'], module))
    return profiles


def compare(image, encoder):
    raw = (EVIDENCE / 'retained-profile-coverage.json').read_bytes()
    coverage = json.loads(raw)
    source = json.loads((EVIDENCE / 'retained-module-inlining.json').read_bytes())
    previous = json.loads((EVIDENCE / 'retained-branch-traffic.json').read_bytes())
    assert coverage['sha256'] == source['sha256'] == previous['sha256'] == REFERENCE_SHA256
    profiles = coverage_modules(coverage, source)
    workloads = list(solver_inputs(image))
    old = {(r['layout_eighths'], r['placement_rva']): r for r in previous['runs']}
    baselines, runs = {}, []
    def execute(eighths, placement, code, functions, blocks):
        positions = {b['label']: b['offset'] for b in blocks}
        fragments = {b['label']: b['fragment'] for b in blocks}
        ranges = {r: source['source'][str(r)]['end_rva'] for r in functions}
        returns = call_returns(code, placement, functions, blocks, image.OPTIONAL_HEADER.ImageBase)
        if eighths not in baselines:
            witness = ExecutionProbe(image, ranges, positions)
            native = ExecutionProbe(image, ranges, positions)
            meter = BranchTraffic(native, ranges.items())
            baselines[eighths] = {}
            for e, graph, expected in workloads:
                assert tuple(witness.run_input(graph, DEFAULT_PARAMETERS).order) == tuple(expected)
                trace = witness.trace
                digest = hashlib.sha256(struct.pack(f'<{len(trace)}I', *trace)).hexdigest()
                counts = meter.run(graph, expected, digest)
                assert native.trace == trace
                baselines[eighths][e] = digest, counts, Counter(trace)
        placed = ExecutionProbe(image, ranges, positions, code=code, placement=placement, returns=returns)
        meter = BranchTraffic(placed, ((placement, placement + len(code)),))
        outcomes = []
        prior = old[eighths, placement]
        same_functions = sorted(functions) == prior['functions']
        for e, graph, expected in workloads:
            digest, before, visits = baselines[eighths][e]
            after = meter.run(graph, expected, digest)
            assert not placed.original_body_visits and Counter(placed.trace) == visits
            assert before['call'] == after['call'] and before['return'] == after['return']
            if same_functions:
                recorded = next(r for r in prior['workloads'] if r['input_eighths'] == e)
                assert before == recorded['source']
            cold = [(label, n) for label, n in visits.items() if fragments[label]]
            outcomes.append(dict(input_eighths=e, trace_sha256=digest, source=before, translated=after,
                                 cold_blocks_executed=len(cold), cold_block_visits=sum(n for _, n in cold)))
        runs.append(dict(layout_eighths=eighths, placement_rva=placement, code_sha256=hashlib.sha256(code).hexdigest(),
                         code_size=len(code), functions=sorted(functions), old_functions=prior['functions'],
                         function_order=list(dict.fromkeys(b['function'] for b in blocks)),
                         blocks=len(blocks), cold_blocks=sum(bool(f) for f in fragments.values()), workloads=outcomes))
    layout = link_region(image, encoder, after_section=execute, profiles=profiles)
    for case in layout['cases']:
        for placement in case['placements']:
            row, = (r for r in runs if r['layout_eighths'] == case['eighths'] and r['placement_rva'] == placement['placement_rva'])
            assert (row['code_size'], row['code_sha256']) == (placement['size'], placement['linked_sha256'])
            assert row['function_order'] == list(case['function_order'])
    for near, far in zip(runs[::2], runs[1::2], strict=True):
        assert near['layout_eighths'] == far['layout_eighths'] and near['workloads'] == far['workloads']
    return dict(sha256=REFERENCE_SHA256, profile_sha256=hashlib.sha256(raw).hexdigest(), runs=runs,
                scope=['Complete profile importer output from the ten measured solver routines, including transitions into the scope',
                       'Original Intel block placement, cold splitting, HFSort, branch repair, alignment, native encoding and final linking at two placements',
                       'The portable reconstruction matches the original function and block orders, fragments, aligned positions, section bytes and effective relocations',
                       'All five linked layouts execute all five workloads. Each pair is checked against its own retained source functions and original solver result'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[1])
    with TemporaryDirectory() as temp:
        result = compare(image, build_encoder(Path(temp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
