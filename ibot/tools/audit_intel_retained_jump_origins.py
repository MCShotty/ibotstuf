"""Attribute executed direct jumps to the original CFG edges, split fragments and final Intel branch repair."""

import argparse
from bisect import bisect_right
from collections import Counter
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile

from .audit_intel_retained_branch_traffic import BranchTraffic
from .audit_intel_retained_execution import DEFAULT_PARAMETERS, EVIDENCE, ExecutionProbe, REFERENCE_SHA256, call_returns, solver_inputs
from .audit_intel_retained_linked_sections import compare as link_region
from .llvm19_mc import build_encoder


def emitted_jumps(code, placement, blocks, functions):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    positions = {placement + b['offset']: b['label'] for b in blocks}
    graph = {b.label: b for fn in functions.values() for b in fn.blocks}
    sites = {}
    for b in blocks:
        start = b['offset']
        source = graph[b['label']]
        instructions = list(decoder.disasm(code[start:start + b['size']], placement + start))
        assert len(instructions) == len(source.code)
        for i, (asm, row) in enumerate(zip(instructions, source.code, strict=True)):
            if asm.id != capstone.x86.X86_INS_JMP or asm.operands[0].type != capstone.x86.X86_OP_IMM:
                continue
            addr = asm.operands[0].imm
            target = positions.get(addr, addr)
            after_conditional = i > 0 and instructions[i-1].group(capstone.CS_GRP_JUMP) and instructions[i-1].id != capstone.x86.X86_INS_JMP
            assert row.opcode in ('JMP_1', 'JMP_4') and row.operands[0][1] == target
            if row.location == 0:
                assert i == len(source.code) - 1 and target in {edge.target for edge in source.successors}
            sites[asm.address] = b['label'], target, bool(after_conditional), row.location == 0
    return graph, sites


def observe(image, eighths, placement, code, functions, blocks, extents, input_graph, expected, trace, prior):
    spans = {r: extents[r] for r in functions}
    positions = {b['label']: b['offset'] for b in blocks}
    returns = call_returns(code, placement, functions, blocks, image.OPTIONAL_HEADER.ImageBase)
    source = BranchTraffic(ExecutionProbe(image, spans, positions), spans.items())
    placed = BranchTraffic(ExecutionProbe(image, spans, positions, code=code, placement=placement, returns=returns),
                          ((placement, placement + len(code)),))
    assert source.run(input_graph, expected, trace) == prior['source']
    assert placed.run(input_graph, expected, trace) == prior['translated']
    assert source.probe.trace == placed.probe.trace
    visits = Counter(source.probe.trace)
    labels = sorted(positions)
    fragments = {b['label']: b['fragment'] for b in blocks}
    graph, sites = emitted_jumps(code, placement, blocks, functions)
    old, new, traits = Counter(), Counter(), {}
    for pc, n in source.counts.items():
        _, kind, target = source.cache[pc]
        if kind == 'direct_jump':
            label = labels[bisect_right(labels, pc) - 1]
            old[label, target] += n
    for pc, n in placed.counts.items():
        if placed.cache[pc][1] == 'direct_jump':
            label, target, follows_conditional, repaired = sites[pc]
            new[label, target] += n
            assert traits.setdefault((label, target), (follows_conditional, repaired)) == (follows_conditional, repaired)
    common, added, removed = old & new, new - old, old - new
    assert (sum(old.values()), sum(new.values())) == (prior['source']['direct_jump'], prior['translated']['direct_jump'])
    totals, added_rows = Counter(), []
    for edge, count in sorted(added.items(), key=lambda item: (-item[1], item[0])):
        label, target = edge
        follows, repaired = traits[edge]
        a, b = fragments[label], fragments.get(target)
        totals['following_conditional' if follows else 'standalone'] += count
        totals['repair_generated' if repaired else 'original_instruction'] += count
        if b is None:
            totals['external'] += count
        else:
            totals['cross_fragment' if a != b else 'same_fragment'] += count
        added_rows.append(dict(source=label, target=target, fragment=a, target_fragment=b, additional_jumps=count,
                               follows_conditional=follows, from_repair=repaired, profile_source_count=graph[label].count,
                               actual_source_visits=visits[label], profile_target_count=graph[target].count if b is not None else None,
                               actual_target_visits=visits[target] if b is not None else None))
    visited_cold = [(k, visits[k], graph[k].count) for k in sorted(labels) if fragments[k] == 1 and visits[k]]
    assert all(count == 0 for _, _, count in visited_cold)
    return dict(layout_eighths=eighths, source_direct_jumps=sum(old.values()), translated_direct_jumps=sum(new.values()),
                shared=sum(common.values()), added=sum(added.values()), removed=sum(removed.values()), categories=dict(totals),
                visited_cold_blocks=len(visited_cold), visits_to_cold_blocks=sum(n for _, n, _ in visited_cold),
                visited_cold=visited_cold, added_edges=added_rows,
                removed_edges=[(*key, count) for key, count in sorted(removed.items(), key=lambda item: (-item[1], item[0]))])


def compare(image, encoder):
    traffic = json.loads((EVIDENCE / 'retained-branch-traffic.json').read_bytes())
    execution = json.loads((EVIDENCE / 'retained-execution.json').read_bytes())
    source = json.loads((EVIDENCE / 'retained-module-inlining.json').read_bytes())
    assert traffic['sha256'] == execution['sha256'] == source['sha256'] == REFERENCE_SHA256
    prior = {(r['layout_eighths'], r['placement_rva']): next(w for w in r['workloads'] if w['input_eighths'] == r['layout_eighths'])
             for r in traffic['runs']}
    traces = {(r['eighths'], r['placement_rva']): next(w['ordered_block_trace_sha256'] for w in r['cases'] if w['input'] == f"profile_{r['eighths']}")
              for r in execution['runs']}
    workloads = {e: (g, expected) for e, g, expected in solver_inputs(image)}
    extents = {int(r): f['end_rva'] for r, f in source['source'].items()}
    matches, placements = {}, []
    def linked(eighths, placement, code, functions, blocks):
        key = eighths, placement
        result = observe(image, eighths, placement, code, functions, blocks, extents, *workloads[eighths], traces[key], prior[key])
        assert matches.setdefault(eighths, result) == result
        placements.append(dict(eighths=eighths, placement_rva=placement, image_sha256=hashlib.sha256(code).hexdigest()))
    assert json.loads(json.dumps(link_region(image, encoder, after_section=linked))) == json.loads((EVIDENCE / 'retained-linked-sections.json').read_bytes())
    assert len(placements) == 10 and len(matches) == 5
    return dict(sha256=REFERENCE_SHA256, profile_interval_scopes=source['measured_range_scopes'], placements=placements,
                cases=list(matches.values()), scope=['Each linked layout runs on its own original training workload at both placements',
                    'A direct jump is matched on the source block label and logical destination. Counts in excess of the matched count are classified',
                    'The final MC instruction and successor come from the graph compared with Intel branch repair and the complete linked code',
                    'Cold-block visit counts come from the actual source execution. Profile counts are the values used for these recorded layouts'])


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
    with TemporaryDirectory() as temp:
        result = compare(image, build_encoder(Path(temp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
