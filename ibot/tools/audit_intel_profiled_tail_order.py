"""Verify the default function-order pass on both packaged numerical routines and their measured tail edges."""

import argparse
from collections import Counter
from dataclasses import replace
import hashlib
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE

from ibot.reference.decoded_function_order import order_decoded_functions
from ibot.reference.function_order import ProfiledFunction
from ibot.reference.inline_module import DirectTarget
from ibot.reference.inline_traversal import InlineInstruction
from .audit_intel_ext_tsp_layout import ExtTSPLayoutProbe
from .audit_intel_function_emission_order import ORIGINAL_BASE, FunctionEmissionOrderProbe
from .audit_intel_function_order_pipeline import FLAGS, FunctionOrderPipelineProbe, verify_placement
from .audit_intel_inline_traversal import CALL_PROFILE_NAME
from .audit_intel_linked_scoring_pair import decoded_function
from .audit_intel_packaged_profiled_scopes import PackagedLayout, read_source, symbolize
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE, ScoreTrace, solver_workloads
from .audit_intel_profiled_tail_layout import BEGIN, CHILD, CHILD_END, END, CallerTrace
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_x86_emission import EMIT_CONTEXT
from .llvm19_mc import build_encoder


RVAS = (CHILD, BEGIN)
ADDRESSES = tuple(ORIGINAL_BASE + rva for rva in RVAS)


def place_native(probe, source, base, ordered, visits, tagged):
    probe.initialize_inliner((CALL_PROFILE_NAME,), True)
    probe.register_function_tree(ADDRESSES)
    public = write_profile_call_symbols(probe, probe.context, probe.functions, (0, 1))
    arena = probe.reserve(0x2000)
    probe.put(EMIT_CONTEXT + 0xe8, '2Q', arena, arena + 0x2000)
    for owner, rva in zip(probe.functions, RVAS, strict=True):
        blocks = source[rva]
        by_offset = {b.offset: probe.reserve(0xd0) for b in blocks}
        owned = tuple(by_offset.values())
        physical = tuple(by_offset[h] for h in ordered[rva])
        for member, pointers in ((0x3e0, owned), (0x410, physical)):
            table = probe.reserve(8 * len(pointers))
            probe.put(table, f'{len(pointers)}Q', *pointers)
            probe.put(owner + member, 'Q2I', table, len(pointers), len(pointers))
        probe.put(owner + 0xa0, 'Q', probe.context)
        probe.put(owner + 0xf8, 'B', 1)
        symbols = {base + addr: label for addr, label in zip(RVAS, public, strict=True)}
        symbols.update({base + rva + b.offset: probe.reserve(0x68) for b in blocks if b.offset})
        rows = symbolize(probe, (row for b in blocks for row in b.rows), symbols, tagged)
        for block, ptr in zip(blocks, owned, strict=True):
            probe.put(ptr + 0x68, '2Q', owner, symbols[base + rva + block.offset])
            probe.put(ptr + 0x98, 'Q', visits[rva][block.offset])
            probe.write_block_code(ptr, [rows[row.address] for row in block.rows], 0)
    records = tuple(ProfiledFunction(address, None, visits[rva][0], 1.0) for rva, address in zip(RVAS, ADDRESSES, strict=True))
    probe.prepare_function_order(records, (2, 2))
    return (records, *probe.order_prepared(records, tuple(flag[-1] for flag in FLAGS)))


def compare(image, tool):
    base = image.OPTIONAL_HEADER.ImageBase
    layout, solver = PackagedLayout(image), ExtTSPLayoutProbe(image)
    source = {rva: read_source(image, rva, end, (), tool, layout.opcodes, external_entries={CHILD})[0]
              for rva, end in ((CHILD, CHILD_END), (BEGIN, END))}
    lengths = {r.address: len(r.encoded) for blocks in source.values() for block in blocks for r in block.rows}
    sizes = {rva: sum(lengths[r.address] for block in blocks for r in block.rows) for rva, blocks in source.items()}
    tails = {b.rows[-1].address for b in source[BEGIN] if b.tail_target}
    assert len(tails) == 2
    caller, child = CallerTrace(image, source[BEGIN]), ScoreTrace(source[CHILD])
    solver.machine.hook_add(UC_HOOK_CODE, caller.observe, begin=BEGIN, end=END - 1)
    solver.machine.hook_add(UC_HOOK_CODE, caller.observe, begin=CHILD, end=CHILD_END - 1)
    solver.machine.hook_add(UC_HOOK_CODE, child.observe, begin=CHILD, end=CHILD_END - 1)
    previous = json.loads((EVIDENCE / 'linked-scoring-pair.json').read_bytes())
    sections = {(tuple(v['caller_block_offsets']), tuple(v['function_rvas'])): v for v in previous['variants']}
    probe, writer = FunctionOrderPipelineProbe(image), FunctionEmissionOrderProbe(image)
    cases = []
    for eighths in solver_workloads(image, solver):
        assert caller.args is None and child.pending is None
        assert len(caller.calls) == caller.visits[0] and len(child.calls) == child.visits[0] == sum(caller.tail_counts.values())
        assert set(child.visits.values()) == set(child.arcs.values()) == {len(child.calls)}
        ordered = {BEGIN: layout.choose(source[BEGIN], base + BEGIN, caller.visits, caller.edges, 1.0),
                   CHILD: layout.choose(source[CHILD], base + CHILD, child.visits, child.arcs, 1.0)}
        extra_profile = caller.visits[0] * sizes[CHILD] // sizes[BEGIN] + 1
        for modeled, both_tagged in product((False, True), repeat=2):
            child_count = extra_profile if modeled else len(child.calls)
            assert child_count >= len(child.calls)
            # Additional entries in the density control follow the same observed seven-block child path.
            visits = {BEGIN: caller.visits, CHILD: Counter(dict.fromkeys(child.visits, child_count))}
            edges = {BEGIN: caller.edges, CHILD: Counter(dict.fromkeys(child.arcs, child_count))}
            tagged = tails if both_tagged else set()
            functions = {}
            for rva, address in zip(RVAS, ADDRESSES, strict=True):
                fn, _ = decoded_function(source[rva], rva, base, ordered[rva], visits[rva], edges[rva], {})
                if not both_tagged and rva == BEGIN:
                    # Keep the jump bytes and callee symbol while clearing only the synthetic tail metadata.
                    blocks = tuple(replace(b, code=tuple(r._replace(operands=r.operands[:1]) if r.location in tails else r
                                                         for r in b.code)) for b in fn.blocks)
                    fn = replace(fn, blocks=blocks)
                functions[address] = fn
            result = order_decoded_functions(functions, {CHILD: DirectTarget(ORIGINAL_BASE + CHILD)},
                                             lambda row: InlineInstruction(lengths[row.location]))
            records, clusters, placement = place_native(probe, source, base, ordered, visits, tagged)
            node_order = tuple(ADDRESSES.index(a) for a in result.node_addresses)
            emitted = verify_placement(probe, writer, node_order, result.graph, records, clusters, placement,
                                       expected_clusters=result.clusters)
            assert emitted == result.emission and placement == result.placement
            assert len(probe.graph.arcs) == int(both_tagged)
            if both_tagged:
                arc, = probe.graph.arcs
                assert arc.weight == len(child.calls) and arc.probability == len(child.calls) / child_count
            order = tuple(a - ORIGINAL_BASE for a in emitted.emitted)
            section = sections[ordered[BEGIN], order]
            cases.append(dict(taken_eighths=eighths, modeled_child_entries=modeled, tail_tags=both_tagged,
                              caller_entries=len(caller.calls), child_entries=child_count,
                              observed_tail_entries=len(child.calls), nodes=probe.graph.nodes, arcs=probe.graph.arcs,
                              clusters=[[RVAS[probe.node_order[n]] for n in c.functions] for c in clusters],
                              emitted_rvas=order, section_bytes=section['section_bytes'],
                              hardware_checked_section_sha256=section['native_linked_sha256']))
        caller.clear()
        child.visits.clear()
        child.arcs.clear()
        child.calls.clear()
    return dict(sha256=REFERENCE_SHA256, source_sizes=sizes, cases=cases,
                scope=['Two admitted packaged functions with single fragments and no saved alternate call records',
                       'Observed block orders and source instructions as seen before the later branch-repair pass',
                       'Original graph builder, normalization, default HFSort, index assignment and writer order',
                       'Annotation and modeled child-density controls applied to the same source instructions'])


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
