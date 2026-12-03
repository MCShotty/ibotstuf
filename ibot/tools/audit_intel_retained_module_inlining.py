"""Run the original inliner on every function retained from the profiled solver region."""

import argparse
import gc
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.decoded_module import normalize_decoded_function, remove_decoded_nops
from ibot.reference.inline_module import DirectTarget, inline_decoded_calls
from ibot.reference.inline_traversal import inline_candidate_summary
from ibot.reference.pe_switch_profile import exception_function_extents
from .audit_intel_leaf_candidate_discovery import CALLER_SITE, decoded_transfers
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_leaf_profile_filter import ProfileFilter, measured_transfers, native_blocks
from .audit_intel_linked_scoring_pair import decoded_function
from .audit_intel_packaged_profiled_scopes import read_source
from .audit_intel_packaged_tail_inlining import graph_digest, instruction_descriptor
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_profiled_tail_layout import BEGIN, CHILD
from .audit_intel_wrapper_inlining import REGISTER_CMP, STACK_CMP, STACK_READS, WrapperInliner, checked_graph
from .audit_intel_wrapper_profile import later_filters
from .llvm19_mc import build_encoder


class ModuleInliner(WrapperInliner):
    # Keep storage for all nine functions separate from the encoder's fixed input pages.
    heap_base = 0x6500000
    heap_size = 0x400000
    max_allocation_size = 0x100000


def retained_profiles(image, prior):
    loaded = prior['loaded'][0]
    start, end = prior['source_span']
    raw = image.get_data(start, end - start)
    extents = [(a, b) for a, b in exception_function_extents(image, image.get_section_by_rva(BEGIN)) if start <= a < end]
    scopes = prior['range_scopes']
    heads = {pc for pc in decoded_transfers(raw, start)[3] if any(a <= pc < b for a, b in scopes)}
    profiles = []
    for measured, old in zip(measured_transfers(image, raw, scopes, heads), prior['cases'], strict=True):
        eighths, branches, intervals, visits, steps = measured
        probe = ProfileFilter(image)
        frequency = probe.apply(raw, loaded, extents, branches, intervals, visits, steps, True, instruction_steps=True)
        kept = later_filters(probe, loaded)['surviving']
        assert eighths == old['eighths'] and kept == tuple(old['modes']['complete']['later']['surviving'])
        assert frequency['retained_rvas'] == kept
        module = {}
        for va, fn in probe.read_index(FRAME + 0xC0):
            blocks, weights = native_blocks(probe, fn, loaded)
            module[va - loaded] = (probe.get(fn + 8, 'Q')[0], blocks, weights)
        assert tuple(module) == kept
        profiles.append((eighths, module))
        del probe
        gc.collect()
    return profiles


def counts_for_source(rva, source, blocks, weights):
    original = {b.start - rva: b.initial_count for b in blocks}
    edges = {(b.start - rva, dst - rva): n for b, group in zip(blocks, weights, strict=True)
             for dst, n in zip(b.successors, group, strict=True)}
    visits = dict(original)
    extra = []
    for block in source:
        if block.offset not in original:
            assert tuple(row.instruction.opcode for row in block.rows) == ('INT3',) and not block.successors
            assert all(not (b.start <= rva + block.offset < b.end) for b in blocks)
            extra.append(block.offset)
            visits[block.offset] = 0
    assert set(visits) == {b.offset for b in source}
    for block in source:
        for dst in block.successors:
            key = block.offset, dst
            if key not in edges:
                assert dst in extra and visits[block.offset] == 0 and block.rows[-1].instruction.opcode == 'CALL64pcrel32'
                edges[key] = 0
    assert set(edges) == {(b.offset, dst) for b in source for dst in b.successors}
    return visits, edges, extra


def compare_inline_module(probe, source, module, edge_order, base, *, after_inline=None):
    rvas = tuple(module)
    visits, arcs, gaps = {}, {}, {}
    tails, outside, local_calls = set(), set(), []
    for addr, (length, blocks, weights) in module.items():
        visits[addr], arcs[addr], gaps[addr] = counts_for_source(addr, source[addr], blocks, weights)
        for block in source[addr]:
            if block.tail_target is not None:
                tails.add(block.rows[-1].address)
            for row in block.rows:
                target = row.direct_target()
                if target is None or addr <= target - base < addr + length:
                    continue
                if target - base in module:
                    assert row.instruction.opcode == 'CALL64pcrel32'
                    local_calls.append((addr, row.address - base, target - base, visits[addr][block.offset]))
                else:
                    outside.add(target - base)

    external = tuple(sorted(outside))
    symbols = (*rvas, *external)
    rows = sum(len(b.rows) for blocks in source.values() for b in blocks)
    result, public = probe.prepare_module(source, visits, arcs, tails, rvas, external, expression_bytes=128 * rows,
                                          edge_order=edge_order, source_base=base)
    clean, incoming, ids, cleanup = {}, {}, {}, []
    for i, (addr, owner) in enumerate(zip(rvas, probe.functions, strict=True)):
        code = source[addr]
        fn, _ = decoded_function(code, addr, base, [b.offset for b in code], visits[addr], arcs[addr], {})
        ids.update({(addr, b.label): (i, j) for j, b in enumerate(fn.blocks)})
        raw_incoming = {}
        for src, dst in edge_order[addr]:
            raw_incoming.setdefault(addr + dst, []).append(addr + src)
        before = checked_graph(fn, symbols, probe.describe_graph(probe.pointer_vector(owner + 0x3E0), public), raw_incoming)
        stats = probe.clean(owner)
        clean[addr] = normalize_decoded_function(remove_decoded_nops(fn))
        after = probe.describe_graph(probe.pointer_vector(owner + 0x3E0), public)
        incoming[addr] = checked_graph(clean[addr], symbols, after, before)
        assert stats[1] == len(fn.blocks) - len(after)
        cleanup.append(stats)

    graphs = probe.run_prepared(rvas, result, public, instruction_budget=40_000_000)
    describe = instruction_descriptor(probe.image, source)
    modeled = inline_decoded_calls(clean, {a: DirectTarget(a) for a in rvas}, describe)
    assert tuple(rvas[i] for i in probe.function_order) == modeled.order
    for functions, candidates in ((clean, probe.before), (modeled.functions, probe.after)):
        expected = tuple(inline_candidate_summary([[describe(row) for row in b.code] for b in functions[a].blocks],
                                                  admitted=True, inline_non_leaf=False) for a in rvas)
        assert candidates == expected
    for i, (addr, owner) in enumerate(zip(rvas, probe.functions, strict=True)):
        fn = modeled.functions[addr]
        assert fn.count == probe.get(owner + 0x1A8, 'Q')[0] and fn.layout == tuple(b.label for b in fn.blocks)
        checked_graph(fn, symbols, graphs[addr], incoming[addr])
        for j, b in enumerate(fn.blocks):
            ids.setdefault((addr, b.label), (i, j))
    assert probe.pops == [ids[key] for key in modeled.heap_pops]
    assert probe.clones == [(ids[s.caller, s.block], s.location, rvas.index(s.callee)) for s in modeled.clones]
    ranked = [(s.location - base, s.charged_count, s.size_change) for s in modeled.clones]
    if after_inline is not None:
        after_inline(probe, public, graphs, modeled, describe)
    return dict(rvas=rvas, external_functions=len(outside), internal_call_sites=local_calls,
                extra_trap_offsets={a: offsets for a, offsets in gaps.items() if offsets}, cleanup=cleanup,
                before=probe.before, after=probe.after, function_order=modeled.order, heap_pops=len(probe.pops),
                clones=ranked, graph_sha256=[graph_digest(graphs[a]) for a in rvas])


def inline_module(probe, source, module, edge_order, stack_control, *, after_inline=None):
    base = probe.image.OPTIONAL_HEADER.ImageBase

    def check_solver_inputs(worker, public, graphs, modeled, describe):
        assert [rva for rva, (_, tail_only) in zip(module, worker.before, strict=True) if not tail_only] == (
            [BEGIN] if stack_control else [])
        charge = module[BEGIN][1][0].initial_count if stack_control else 0
        clones = [(s.location - base, s.charged_count, s.size_change) for s in modeled.clones]
        assert clones == ([(CALLER_SITE, charge, 177)] if stack_control else [])
        assert worker.stats == (charge, 0, int(stack_control), int(stack_control), 177 * int(stack_control))
        if after_inline is not None:
            after_inline(worker, public, graphs, modeled, describe)

    return compare_inline_module(probe, source, module, edge_order, base, after_inline=check_solver_inputs)


def read_region(image, profiles, encoder, opcodes):
    lengths = {a: n for _, module in profiles for a, (n, _, _) in module.items()}
    source, metadata, edge_order = {}, {}, {}
    for a, length in sorted(lengths.items()):
        edge_order[a] = []
        source[a], metadata[a] = read_source(image, a, a + length, (), encoder, opcodes, external_entries={CHILD},
                                             edge_order=edge_order[a])
    return lengths, source, metadata, edge_order


def compare(data, encoder):
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[1])
    prior = json.loads((EVIDENCE / 'wrapper-profile.json').read_bytes())
    assert prior['sha256'] == REFERENCE_SHA256
    profiles = retained_profiles(image, prior)
    probe = ModuleInliner(image)
    lengths, source, metadata, edge_order = read_region(image, profiles, encoder, probe.opcodes)
    changed = bytearray(data)
    for a in STACK_READS:
        offset = image.get_offset_from_rva(a)
        assert changed[offset:offset + len(STACK_CMP)] == STACK_CMP
        changed[offset:offset + len(STACK_CMP)] = REGISTER_CMP
    control = pefile.PE(data=bytes(changed), fast_load=True)
    control_edges = []
    scoring, _ = read_source(control, BEGIN, BEGIN + lengths[BEGIN], (), encoder, probe.opcodes, external_entries={CHILD},
                             edge_order=control_edges)
    assert control_edges == edge_order[BEGIN]
    runs = []
    for eighths, module in profiles:
        assert all(n == lengths[a] for a, (n, _, _) in module.items())
        subset = {a: source[a] for a in module}
        runs.append(dict(eighths=eighths, original=inline_module(probe, subset, module, edge_order, False),
                         stack_control=inline_module(probe, {**subset, BEGIN: scoring}, module, edge_order, True)))
    return dict(sha256=REFERENCE_SHA256, scan_span=prior['source_span'], measured_range_scopes=prior['range_scopes'],
                source=metadata, runs=runs,
                scope=['All functions retained from the scanned region with the input profile of checkpoint 599',
                       'BOLT block construction from original bytes, followed by native NOP removal, CFG cleanup and inlining',
                       'Calls leaving the retained set have symbols but no registered body in this replay'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    with TemporaryDirectory() as tmp:
        result = compare(data, build_encoder(Path(tmp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
