"""Replay the default cleanup and inliner on the solver wrapper and its scoring callee."""

import argparse
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ

from ibot.reference.decoded_module import X86_NOPS, normalize_decoded_function, remove_decoded_nops
from ibot.reference.inline_module import DirectTarget, inline_decoded_calls
from ibot.reference.inline_traversal import inline_candidate_summary
from .audit_intel_early_cfg import NativeEarlyCFG
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_leaf_candidate_discovery import CALLER_SITE
from .audit_intel_linked_scoring_pair import decoded_function
from .audit_intel_packaged_profiled_scopes import read_source
from .audit_intel_packaged_tail_inlining import PackagedInliner, graph_digest, graph_rows, instruction_descriptor
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_preserved_block_alignment import PreservedBlockProbe
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_profiled_tail_layout import BEGIN, CHILD, END
from .audit_intel_secondary_entry_normalization import METHODS, SUPPORT, VTABLE
from .audit_intel_x86_shortening import map_ranges
from .llvm19_mc import build_encoder


STACK_READS = (0x86B6FF, 0x86B745, 0x86B777)
STACK_CMP, REGISTER_CMP = bytes.fromhex('807c242800'), bytes.fromhex('4180782800')


class WrapperInliner(NativeEarlyCFG, PackagedInliner):
    def __init__(self, image):
        super().__init__(image)
        self.install_early_cfg(image)
        map_ranges(self.machine, image, SUPPORT.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for slot, target in METHODS:
            self.put(VTABLE + slot, 'Q', target)

    def clean(self, owner):
        tree = self.reserve(0x40)
        put_address_tree(self, tree, ())
        self.put(owner + 0x3A8, 'Q', tree)
        for node in self.pointer_vector(owner + 0x3E0):
            self.put(node + 0xC1, 'B', 1)
        return self.normalize_native(owner, True)


def checked_graph(function, symbols, observed, prior):
    # These CFGs have distinct successors. Redirecting an edge removes its source
    # from the old incoming vector and appends it to the destination's vector.
    rows = graph_rows(function, symbols)
    labels = [block.label for block in function.blocks]
    next_incoming = {}
    for label, (count, code, edges, preds), actual in zip(labels, rows, observed, strict=True):
        present = tuple(labels[i] for i in preds)
        assert len(set(present)) == len(present)
        old = prior.get(label, ())
        ordered = (*[p for p in old if p in present], *[p for p in present if p not in old])
        assert actual == (count, code, edges, tuple(labels.index(p) for p in ordered)), label
        next_incoming[label] = ordered
    return next_incoming


def profile_pair(wrapper, source, caller_profile, wrapper_profile):
    scoring, wrapping = source[BEGIN], source[wrapper]
    complete = wrapper_profile['modes']['complete']
    offsets = tuple(b.offset for b in wrapping)
    assert tuple(complete['block_offsets']) == offsets
    visits = {BEGIN: dict(zip((b.offset for b in scoring), caller_profile['block_visits'], strict=True)),
              wrapper: dict(zip(offsets, complete['counts'], strict=True))}
    arcs = {BEGIN: {(b.offset, dst): count for b, group in zip(scoring, caller_profile['edge_counts'], strict=True)
                    for dst, count in zip(b.successors, group, strict=True)},
            wrapper: {(src, dst): count for src, group in zip(offsets, complete['edges'], strict=True)
                      for dst, count in group}}
    assert complete['call'] == visits[BEGIN][0] == caller_profile['caller_entries']
    return visits, arcs


def replay(probe, source, describe, profile, replaced):
    rvas = tuple(source)
    _, wrapper = rvas
    symbols = (*rvas, CHILD)
    base = probe.image.OPTIONAL_HEADER.ImageBase
    tail_sites = {b.rows[-1].address for b in source[BEGIN] if b.tail_target is not None}
    visits, arcs = profile
    result, public = probe.prepare_module(source, visits, arcs, tail_sites, rvas, (CHILD,))
    clean, incoming, block_ids = {}, {}, {}
    for i, (rva, owner) in enumerate(zip(rvas, probe.functions, strict=True)):
        offsets = tuple(b.offset for b in source[rva])
        fn, _ = decoded_function(source[rva], rva, base, offsets, visits[rva], arcs[rva], {})
        block_ids.update({(rva, b.label): (i, j) for j, b in enumerate(fn.blocks)})
        raw = probe.describe_graph(probe.pointer_vector(owner + 0x3E0), public)
        before = checked_graph(fn, symbols, raw, {})
        stats = probe.clean(owner)
        assert stats == ((1, 4, 0) if rva == wrapper else (0, 0, 0))
        clean[rva] = normalize_decoded_function(remove_decoded_nops(fn))
        after = probe.describe_graph(probe.pointer_vector(owner + 0x3E0), public)
        incoming[rva] = checked_graph(clean[rva], symbols, after, before)

    graphs = probe.run_prepared(rvas, result, public)
    modeled = inline_decoded_calls(clean, {rva: DirectTarget(rva) for rva in rvas}, describe)
    for module, observed in ((clean, probe.before), (modeled.functions, probe.after)):
        summaries = tuple(inline_candidate_summary([[describe(row) for row in block.code] for block in module[a].blocks],
                                                   admitted=True, inline_non_leaf=False) for a in rvas)
        assert summaries == observed
    assert probe.before == ((182, len(replaced) < len(STACK_READS)), (240, True))
    assert tuple(rvas[i] for i in probe.function_order) == modeled.order == (wrapper, BEGIN)
    for i, (rva, owner) in enumerate(zip(rvas, probe.functions, strict=True)):
        fn = modeled.functions[rva]
        assert fn.count == probe.get(owner + 0x1A8, 'Q')[0]
        assert tuple(b.label for b in fn.blocks) == fn.layout
        checked_graph(fn, symbols, graphs[rva], incoming[rva])
        for j, block in enumerate(fn.blocks):
            block_ids.setdefault((rva, block.label), (i, j))
    assert probe.pops == [block_ids[key] for key in modeled.heap_pops]
    assert probe.clones == [(block_ids[s.caller, s.block], s.location, rvas.index(s.callee)) for s in modeled.clones]
    inline = len(replaced) == len(STACK_READS)
    expected_charge = visits[BEGIN][0] if inline else 0
    assert probe.stats == (expected_charge, 0, int(inline), int(inline), 177 * int(inline))
    assert [(s.location - base, s.charged_count, s.size_change) for s in modeled.clones] == (
        [(CALLER_SITE, expected_charge, 177)] if inline else [])
    nested = [r.location - base for _, body, _, _ in graphs[wrapper] for r in body
              if r.opcode == 'CALL64pcrel32' and r.location in tail_sites]
    assert sorted(nested) == (sorted(r - base for r in tail_sites) if inline else [])
    return dict(callee_tail_only=probe.before[0][1], wrapper_blocks=len(graphs[wrapper]),
                wrapper_size_estimate=probe.after[1][0], charged=expected_charge, nested_calls=nested,
                callee_entries_remaining=modeled.functions[BEGIN].count, heap_pops=len(probe.pops),
                graph_sha256={str(rva): graph_digest(graphs[rva]) for rva in rvas})


def compare(data, encoder):
    image = pefile.PE(data=data, fast_load=True)
    probe = WrapperInliner(image)
    wrapper_profile = json.loads((EVIDENCE / 'wrapper-profile.json').read_bytes())
    caller_profile = json.loads((EVIDENCE / 'profiled-tail-layout.json').read_bytes())
    assert wrapper_profile['sha256'] == caller_profile['sha256'] == REFERENCE_SHA256
    wrapper, end = wrapper_profile['range_scopes'][-1]
    assert wrapper == wrapper_profile['wrapper'] and wrapper_profile['call_rva'] == CALLER_SITE
    wrapper_code, wrapper_meta = read_source(image, wrapper, end, (), encoder, probe.opcodes)
    alignment = PreservedBlockProbe(image)
    for name in (*sorted(X86_NOPS), 'MOV64rr'):
        assert alignment.classify(name, False) == (False, name in X86_NOPS)
        assert alignment.create(True, 32, True) == ((32 if name in X86_NOPS else 1), 0)

    variants = []
    for mask in range(1 << len(STACK_READS)):
        control = bytearray(data)
        replaced = []
        for i, rva in enumerate(STACK_READS):
            offset = image.get_offset_from_rva(rva)
            assert control[offset:offset + len(STACK_CMP)] == STACK_CMP
            if mask & (1 << i):
                control[offset:offset + len(STACK_CMP)] = REGISTER_CMP
                replaced.append(rva)
        sample = pefile.PE(data=bytes(control), fast_load=True) if replaced else image
        scoring, meta = read_source(sample, BEGIN, END, (), encoder, probe.opcodes, external_entries={CHILD})
        assert [b.offset for b in scoring] == caller_profile['source']['block_offsets']
        assert [list(b.successors) for b in scoring] == caller_profile['source']['successors']
        if not replaced:
            assert meta['sha256'] == caller_profile['source']['sha256']
        source = {BEGIN: scoring, wrapper: wrapper_code}
        describe = instruction_descriptor(image, source)
        runs = []
        for caller, case in zip(caller_profile['workloads'], wrapper_profile['cases'], strict=True):
            eighths = case['eighths']
            assert caller['taken_eighths'] == eighths
            run = replay(probe, source, describe, profile_pair(wrapper, source, caller, case), replaced)
            runs.append(dict(eighths=eighths, **run))
        variants.append(dict(replaced_reads=replaced, source_sha256=meta['sha256'], runs=runs))
    return dict(sha256=REFERENCE_SHA256, wrapper=wrapper_meta, callee=BEGIN, external_scorer=CHILD,
                stack_reads=STACK_READS, original_bytes=STACK_CMP.hex(), control_bytes=REGISTER_CMP.hex(),
                alignment_opcodes=sorted(X86_NOPS), call_site=CALLER_SITE, variants=variants,
                scope=['Two naturally retained functions with five measured profiles and the distance scorer external',
                       'The original cleanup and inliner run in one native context for each comparison',
                       'Same-length register substitutions exercise compiler decisions using the original profiles'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    with TemporaryDirectory() as temp:
        output = compare(data, build_encoder(Path(temp)))
    args.out.write_text(json.dumps(output, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
