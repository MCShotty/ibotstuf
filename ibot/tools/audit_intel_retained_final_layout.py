"""Replay final branch repair, CFG normalization, wait rewriting and alignment on the retained modules."""

import argparse
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.decoded_block_layout import decoded_block_alignments
from ibot.reference.decoded_module import normalize_decoded_function
from ibot.reference.guarded_block_layout import JCC, fix_guarded_branches
from ibot.reference.wait_instructions import replace_first_tpause
from .audit_intel_inline_late_cfg import ALIGN_BLOCKS, NORMALIZE_CALLBACK, REPAIR
from .audit_intel_linked_inline_fragments import FinalLayout
from .audit_intel_packaged_tail_inlining import graph_digest, graph_rows
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_block_placement import RegionLayout
from .audit_intel_retained_function_order import compare as order_region
from .audit_intel_tpause import IS_TPAUSE, WORKER as WAIT_WORKER, install_wait_worker
from .audit_intel_x86_emission import EMIT_CONTEXT, ENCODER, SUBTARGET
from .llvm19_mc import build_encoder


class RetainedFinalLayout(FinalLayout):
    heap_base, heap_size = RegionLayout.heap_base, RegionLayout.heap_size
    max_allocation_size = RegionLayout.max_allocation_size

    def __init__(self, image):
        super().__init__(image)
        install_wait_worker(self, image)
        self.machine.hook_add(UC_HOOK_CODE, self.record_worker, begin=WAIT_WORKER, end=WAIT_WORKER)
        self.machine.hook_add(UC_HOOK_CODE, self.wait_instruction, begin=IS_TPAUSE, end=IS_TPAUSE)

    def wait_instruction(self, _machine, _pc, _size, _data):
        self.wait_checks += 1

    def import_module(self, layout, split, functions):
        self.heap_cursor, self.context, self.public = layout.heap_cursor, layout.context, layout.public
        self.mc_context, self.locked = EMIT_CONTEXT, False
        self.put(EMIT_CONTEXT + 0xB8, 'Q', layout.get(EMIT_CONTEXT + 0xB8, 'Q')[0])
        self.adopt_split(split)
        span = 0x2000 + 128 * sum(len(b.code) for fn in functions.values() for b in fn.blocks)
        arena = self.reserve(span)
        self.put(EMIT_CONTEXT + 0xE8, '2Q', arena, arena + span)
        self.put(self.context + 0x3B0, 'Q', ENCODER)
        self.put(self.context + 0x3D0, 'Q', SUBTARGET)

    def run_callback(self, worker, owner, stats_bytes):
        callback, stats = self.reserve(0x10), self.reserve(stats_bytes)
        self.put(callback + 8, 'Q', stats)
        self.call(worker, ((reg.UC_X86_REG_RCX, callback), (reg.UC_X86_REG_RDX, owner)), count=10_000_000)
        return stats

    def check_graph(self, owner, function, symbols, labels):
        owned = self.vector(owner + 0x3E0)
        assert tuple(labels[b] for b in owned) == tuple(b.label for b in function.blocks)
        assert tuple(labels[b] for b in self.vector(owner + 0x410)) == function.layout
        observed = self.describe_graph(owned, ())
        for real, model in zip(observed, graph_rows(function, symbols), strict=True):
            assert real[:3] == model[:3] and sorted(real[3]) == sorted(model[3])
        return observed

    def finish_function(self, owner, source, fragments, symbols, instruction_size):
        self.caller, self.workers, self.wait_checks = owner, [], 0
        owned = self.vector(owner + 0x3E0)
        labels = dict(zip(owned, (b.label for b in source.blocks), strict=True))
        before = self.describe_graph(owned, ())
        repaired = fix_guarded_branches(source, fragments=fragments)
        self.call(REPAIR, ((reg.UC_X86_REG_RCX, owner),), count=10_000_000)
        fixed = self.check_graph(owner, repaired, symbols, labels)

        normalized = normalize_decoded_function(repaired, fragments=fragments)
        stats = self.run_callback(NORMALIZE_CALLBACK, owner, 0x20)
        removed, duplicates = self.get(stats + 0x10, '2Q')
        assert removed == len(repaired.blocks) - len(normalized.blocks)
        normalized_graph = self.check_graph(owner, normalized, symbols, labels)

        waited = replace(normalized, blocks=tuple(replace(b, code=replace_first_tpause(b.code)) for b in normalized.blocks))
        stats = self.run_callback(WAIT_WORKER, owner, 0x20)
        replacements, = self.get(stats + 0x10, 'I')
        assert replacements == sum(a.code != b.code for a, b in zip(normalized.blocks, waited.blocks, strict=True))
        assert self.wait_checks == sum(next((i + 1 for i, row in enumerate(b.code) if row.opcode == 'TPAUSE'), len(b.code))
                                       for b in normalized.blocks)
        graph = self.check_graph(owner, waited, symbols, labels)
        assert self.workers == [REPAIR, NORMALIZE_CALLBACK] + [REPAIR] * bool(removed or duplicates) + [WAIT_WORKER]

        pointers = self.vector(owner + 0x410)
        prior = {labels[p]: self.get(p + 0x90, '2I') for p in pointers}
        has_cfg, = self.get(owner + 0xF8, 'B')
        requested = decoded_block_alignments(waited, instruction_size, has_cfg=bool(has_cfg))
        stats = self.reserve(0x48)
        self.call(ALIGN_BLOCKS, ((reg.UC_X86_REG_RCX, stats), (reg.UC_X86_REG_RDX, owner),
                                 (reg.UC_X86_REG_R8, 0)), count=10_000_000)
        assert self.workers[-1] == ALIGN_BLOCKS and not self.locked
        assert self.get(stats + 0x40, 'Q') == (int(bool(requested)),)
        for p in pointers:
            label = labels[p]
            assert self.get(p + 0x90, '2I') == requested.get(label, prior[label])
        assert self.check_graph(owner, waited, symbols, labels) == graph

        def conditions(fn):
            return {r.location: r.operands[1][1] for b in fn.blocks for r in b.code if r.opcode in JCC}

        original_conditions, final_conditions = conditions(source), conditions(waited)
        assert original_conditions.keys() == final_conditions.keys()
        source_blocks = {b.label: b for b in source.blocks}
        final_blocks = {b.label: b for b in waited.blocks}
        requests = [dict(block=label, count=final_blocks[label].count, fragment=fragments[label],
                         encoded_bytes=sum(map(instruction_size, final_blocks[label].code)), boundary=boundary, padding_limit=limit)
                    for label, (boundary, limit) in requested.items()]
        result = dict(rva=source.entry, entry_count=source.count, layout=waited.layout,
                      blocks_changed_since_placement=sum(source_blocks[b.label].code != b.code for b in waited.blocks),
                      changed_in_final_repair=sum(a[1] != b[1] for a, b in zip(before, fixed, strict=True)),
                      inverted_conditions=sum(final_conditions[pc] != c for pc, c in original_conditions.items()),
                      normalized_removed=removed, normalized_duplicates=duplicates, wait_checks=self.wait_checks,
                      wait_replacements=replacements, alignment_requests=requests,
                      repaired_graph_sha256=graph_digest(fixed), normalized_graph_sha256=graph_digest(normalized_graph),
                      final_graph_sha256=graph_digest(graph))
        return result


def compare(image, encoder, *, after_layout=None, profiles=None):
    base = image.OPTIONAL_HEADER.ImageBase
    prior = json.loads((EVIDENCE / 'retained-function-order.json').read_bytes())
    assert prior['sha256'] == REFERENCE_SHA256
    cases = []

    def finish(eighths, layout, split, owners, ordered, tags, placement, describe):
        probe = RetainedFinalLayout(image)
        probe.import_module(layout, split, ordered)
        symbols = tuple(split.target_symbols()[ptr][0] for ptr in layout.public)
        assert symbols[:len(owners)] == tuple(owners) and len(set(symbols)) == len(symbols)
        rows = []
        for rva in placement['emitted_rvas']:
            rows.append(probe.finish_function(owners[rva], ordered[rva], tags[base + rva], symbols,
                                              lambda inst: describe(inst).size))
        physical = tuple(label for fragment in (0, 1) for fn in rows for label in fn['layout']
                         if tags[base + fn['rva']][label] == fragment)
        assert physical == tuple(placement['physical_block_rvas'])
        cases.append(dict(eighths=eighths, functions=rows))
        if after_layout is not None:
            after_layout(probe, owners, ordered, {r: tags[base + r] for r in owners}, symbols, cases[-1])

    observed = order_region(image, encoder, after_order=finish, profiles=profiles)
    if profiles is None:
        assert json.loads(json.dumps(observed)) == prior
    return dict(sha256=REFERENCE_SHA256, cases=cases,
                scope=['The five verified retained layouts after original HFSort, using the native post-split function objects',
                       'Native final branch repair, CFG normalization, TPAUSE worker and block alignment',
                       'Every instruction and ordered successor weight, all predecessor memberships, and every block alignment field',
                       'Alignment requests are recorded before the section writer inserts or skips padding'])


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
    with TemporaryDirectory() as tmp:
        result = compare(image, build_encoder(Path(tmp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
