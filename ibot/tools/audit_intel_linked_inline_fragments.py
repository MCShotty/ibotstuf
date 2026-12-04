"""Link the inlined scorer's hot and cold fragments through Intel's writer and execute the resulting sections."""

import argparse
from dataclasses import replace
import gc
import hashlib
from itertools import groupby
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.alignment import AlignmentOptions
from ibot.reference.decoded_module import normalize_decoded_function
from ibot.reference.ext_tsp import DEFAULT_PARAMETERS, jump_score
from ibot.reference.guarded_block_layout import fix_guarded_branches
from ibot.reference.inline_module import DirectTarget, inline_decoded_calls
from ibot.reference.llvm_split_replay import encode_fixed_rows, encoding_key
from ibot.reference.split_call_image import emit_guarded_split_call_image
from .audit_intel_ext_tsp_layout import ExtTSPLayoutProbe
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_late_cfg import ALIGN_BLOCKS, NORMALIZE_CALLBACK, OPTION_SITES, REPAIR
from .audit_intel_linked_scoring_pair import boundary_cases, hardware, native_section, read_literals
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_packaged_inline_split import InlinedBlockLayout, SourceBlocks, SplitBytes
from .audit_intel_packaged_tail_inlining import decoded_pair, instruction_descriptor, measured_profiles, read_pair
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE, bind_load, bits, solver_workloads
from .audit_intel_profiled_scalar_split import copy_data
from .audit_intel_profiled_tail_layout import BEGIN, CHILD, CHILD_END, END, CallerTrace
from .audit_intel_profiled_tail_order import RVAS
from .audit_intel_split_branch_sizing import EXPRESSIONS
from .audit_intel_x86_emission import EMIT_CONTEXT, EmissionProbe
from .llvm19_mc import build_encoder


class FinalLayout(InlinedBlockLayout):
    def adopt_split(self, split):
        copy_data(self, split, self.heap_base, self.heap_cursor - self.heap_base)
        copy_data(self, split, split.heap_base, split.heap_cursor - split.heap_base)
        copy_data(self, split, EXPRESSIONS, 0x2000)
        self.allocations = dict(split.allocations)
        target = self.reserve(0x40)
        self.put(target + 0x20, 'I', 0x26)
        self.put(self.context + 0x380, 'Q', target)
        for owner in split.owners.values():
            self.put(owner + 0xA0, 'Q', self.context)
            tables = self.reserve(0x40)
            put_address_tree(self, tables, ())
            self.put(owner + 0x3A8, 'Q', tables)
        for (_, option, _, _), value in zip(OPTION_SITES, AlignmentOptions(), strict=True):
            self.put(option, 'I', value)

    def finish(self, owner):
        self.caller, self.workers = owner, []
        owned = self.vector(owner + 0x3E0)
        before = self.vector(owner + 0x410)
        self.call(REPAIR, ((reg.UC_X86_REG_RCX, owner),), count=300_000)
        callback, stats = self.reserve(0x10), self.reserve(0x20)
        self.put(callback + 8, 'Q', stats)
        self.call(NORMALIZE_CALLBACK, ((reg.UC_X86_REG_RCX, callback), (reg.UC_X86_REG_RDX, owner)), count=300_000)
        stats = self.reserve(0x48)
        self.call(ALIGN_BLOCKS, ((reg.UC_X86_REG_RCX, stats), (reg.UC_X86_REG_RDX, owner),
                                 (reg.UC_X86_REG_R8, 0)), count=300_000)
        physical = self.vector(owner + 0x410)
        assert owned == self.vector(owner + 0x3E0) and before == physical
        assert self.workers == [REPAIR, NORMALIZE_CALLBACK, ALIGN_BLOCKS]
        assert all(self.get(b + 0x90, '2I') == (1, 0) for b in owned) and not self.locked
        return self.describe_graph(physical, ())


def bind_data(function, sites):
    blocks = tuple(replace(b, code=tuple(bind_load(row, (SYMBOL, sites[row.location][0])) if row.location in sites else row
                                       for row in b.code)) for b in function.blocks)
    return replace(function, blocks=blocks)


def collect_inputs(image, source, solver):
    trace = CallerTrace(image, source[BEGIN])
    solver.machine.hook_add(UC_HOOK_CODE, trace.observe, begin=BEGIN, end=END - 1)
    solver.machine.hook_add(UC_HOOK_CODE, trace.observe, begin=CHILD, end=CHILD_END - 1)
    previous = json.loads((EVIDENCE / 'profiled-tail-layout.json').read_bytes())
    inputs = []
    for eighths, case in zip(solver_workloads(image, solver), previous['workloads'], strict=True):
        assert eighths == case['taken_eighths'] and trace.args is None
        assert hashlib.sha256(b''.join(struct.pack('<6Q', *row) for row in trace.calls)).hexdigest() == case['input_result_sha256']
        inputs.extend(trace.calls)
        trace.clear()
    assert len(inputs) == previous['total_entries']
    return inputs


def compare_branch_forms(function, trial, image):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    def jumps(code):
        rows = list(decoder.disasm(code, 0))
        assert sum(row.size for row in rows) == len(code)
        return [(row.mnemonic, row.size) for row in rows if row.group(capstone.CS_GRP_JUMP)]

    starts = sorted(image.positions.values())
    ends = dict(zip(starts, (*starts[1:], len(image.code)), strict=True))
    changes = []
    for i, label in enumerate(function.layout):
        lo, hi = trial['block_ranges'][i]
        before = jumps(trial['sections'][trial['fragments'][i]][lo:hi])
        start = image.positions[BEGIN, label]
        after = jumps(image.code[start:ends[start]])
        for j, ((op, old), (final_op, new)) in enumerate(zip(before, after, strict=True)):
            assert op == final_op
            if old != new:
                changes.append(dict(physical_block=i, branch_ordinal=j, opcode=op, trial_bytes=old, linked_bytes=new))
    return changes


def compare(image, tool, directory):
    inliner, layout, encoder = SourceBlocks(image), FinalLayout(image), EmissionProbe(image)
    source = read_pair(image, tool, inliner.opcodes)
    describe = instruction_descriptor(image, source)
    tails = {b.rows[-1].address for b in source[BEGIN] if b.tail_target is not None}
    solver = ExtTSPLayoutProbe(image)
    measured = collect_inputs(image, source, solver)
    sites, literals = read_literals(image, source, solver, DEFAULT_PARAMETERS)
    fixed = encode_fixed_rows([bind_load(r.instruction, (IMMEDIATE, 0)) if r.address in sites else r.instruction
                               for blocks in source.values() for b in blocks for r in b.rows], tool)
    raw = image.get_data(CHILD, END - CHILD)
    fields = {pc - image.OPTIONAL_HEADER.ImageBase - CHILD + offset: target for pc, (target, offset) in sites.items()}
    images = {'packaged_pair': (raw, BEGIN - CHILD, fields)}
    writer = ModuleRelocationWriter(image, layout.opcodes['CALL64pcrel32'],
                                    extra_opcodes=[layout.opcodes[n] for n in ('LEA64r', 'MOV32rm', 'MOVSDrm')])
    prior = json.loads((EVIDENCE / 'packaged-split-placement.json').read_bytes())
    assert prior['sha256'] == REFERENCE_SHA256
    cases = []
    for (eighths, visits, arcs), placement in zip(measured_profiles(image, source), prior['cases'], strict=True):
        assert eighths == placement['taken_eighths']
        graphs = inliner.run_pair(source, visits, arcs, tails)
        owners = dict(zip(RVAS, inliner.functions, strict=True))
        inputs = decoded_pair(image, source, visits, arcs, tails)
        functions = inline_decoded_calls(inputs, {r: DirectTarget(r) for r in RVAS}, describe).functions
        layout.adopt(inliner)
        ordered = {r: layout.order(o, graphs[r], functions[r], describe) for r, o in owners.items()}
        split = SplitBytes(image)
        split.import_functions(layout, owners, extra_regions=())
        physical_tags, fragments, final = {}, {}, {}
        caller_trial = None
        for rva, fn in ordered.items():
            decision = split.run(rva)
            if rva == BEGIN:
                assert decision['retained']
                caller_trial = decision['measured'][-1]
            tags = physical_tags[rva] = decision['final_fragments']
            labels = fragments[rva] = dict(zip(fn.layout, tags, strict=True))
            repaired = fix_guarded_branches(fn, fragments=labels)
            final[rva] = bind_data(normalize_decoded_function(repaired, fragments=labels), sites)
            assert final[rva].layout == fn.layout
        layout.adopt_split(split)
        final_graphs = {rva: layout.finish(owner) for rva, owner in owners.items()}
        order = tuple(placement['emitted_rvas'])
        expected_groups = [[r, tag, len(tuple(group))] for tag in (0, 1) for r in order
                           for fragment, group in groupby(physical_tags[r]) if fragment == tag]
        assert expected_groups == placement['writer_fragments']
        source_rvas = {r: r for r in literals}
        block_symbols = {r: {label: label for label in f.layout} for r, f in final.items()}
        translated = 0x700000
        built = emit_guarded_split_call_image(final, order, {CHILD: DirectTarget(CHILD)}, lambda r: fixed[encoding_key(r)],
                                              fragments=fragments, block_symbols=block_symbols, block_alignments={},
                                              source_rvas=source_rvas, translated_rva=translated)
        linked, external = native_section(writer, encoder, layout.opcodes, final_graphs, order, sites, source_rvas,
                                          translated, built, fragment_tags=physical_tags,
                                          expected_tails=len(placement['surviving_tail_sites']))
        fields = {item[5]: item[3] for item in built.original_relocations}
        assert set(fields.values()) == set(literals)
        assert len(fields) == sum(row.location in sites for f in final.values() for b in f.blocks for row in b.code)
        images[f'inlined_{eighths}'] = (built.image.code, built.image.extents[BEGIN, 0][0], fields)
        changes = compare_branch_forms(final[BEGIN], caller_trial, built.image)
        cases.append(dict(taken_eighths=eighths, section_bytes=len(built.image.code), linked_native_sha256=linked,
                          fragment_extents=[(r, f, lo, hi) for (r, f), (lo, hi) in built.image.extents.items()],
                          remaining_tail_jumps=external, caller_branch_width_changes=changes, local_relocations=built.image.relocations,
                          data_relocations=built.original_relocations))
        del split
        gc.collect()
    default_host = hardware(directory, images, literals, measured + boundary_cases(DEFAULT_PARAMETERS))
    custom = replace(DEFAULT_PARAMETERS, fallthrough_weight_cond=1.25, fallthrough_weight_uncond=1.5,
                     forward_weight_cond=0.125, forward_weight_uncond=0.25, backward_weight_cond=0.5,
                     backward_weight_uncond=0.75, forward_distance=7, backward_distance=11)
    solver.set_options(custom)
    other_sites, other_literals = read_literals(image, source, solver, custom)
    assert sites == other_sites
    changed = [(*args[:-1], bits(jump_score(*args[:-1], custom))) for args in measured]
    assert all(a[-1] != b[-1] for a, b in zip(measured, changed, strict=True))
    other_host = hardware(directory, images, other_literals, changed + boundary_cases(custom))
    return dict(sha256=REFERENCE_SHA256, cases=cases, recorded_inputs=len(measured),
                boundary_inputs_per_setting=len(boundary_cases(custom)), hardware=[default_host, other_host],
                scope=['Two admitted numerical functions and the writer block order verified in checkpoint 593',
                       'Native final branch repair, CFG normalization, block alignment, writer fixups and original data relocations',
                       'Packaged code and all five reconstructed sections executed on x86-64 hardware using the Windows x64 ABI'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected reference DLL')
    with TemporaryDirectory() as temp:
        result = compare(pefile.PE(data=data, fast_load=True), build_encoder(Path(temp)), Path(temp))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
