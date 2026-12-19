"""Follow the packaged tail clones through Intel's default block ordering and cold split measurements."""

import argparse
import gc
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as reg

from ibot.reference.block_order import ext_tsp_inputs
from ibot.reference.decoded_block_layout import place_profiled_blocks
from ibot.reference.decoded_split import plan_decoded_split
from ibot.reference.guarded_block_layout import SYMBOL
from ibot.reference.inline_module import DirectTarget, inline_decoded_calls
from .audit_intel_default_block_order import EXT_SOLVER, EXT_TSP, INSTALL, RELEASE
from .audit_intel_packaged_tail_inlining import (
    PackagedInliner, decoded_pair, graph_digest, graph_rows, instruction_descriptor, measured_profiles, read_pair,
)
from .audit_intel_pass_dispatch import REFERENCE_SHA256, read_rva
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_profiled_scalar_split import ProfiledSplitProbe, copy_data
from .audit_intel_profiled_switch_layout import ObservedBlockLayout
from .audit_intel_profiled_tail_layout import BEGIN, CHILD
from .audit_intel_profiled_tail_order import RVAS
from .audit_intel_split_fragment_emission import ASSEMBLER
from .audit_intel_x86_emission import EMIT_CONTEXT
from .llvm19_mc import build_encoder


class SourceBlocks(PackagedInliner):
    def setup_function(self, *args):
        blocks = super().setup_function(*args)
        # The native block constructor also initializes these fields on every allocated clone.
        assert read_rva(self.image, 0x2C5F17, 9) == bytes.fromhex('66 c7 83 c0 00 00 00 01 01')
        for block in blocks:
            self.put(block + 0x90, 'Q', 1)
            self.put(block + 0xAC, 'I', 0xffffffff)
            self.put(block + 0xB4, 'I', 0xfffffffe)
            self.put(block + 0xC0, 'H', 0x101)
        return blocks


class InlinedBlockLayout(ObservedBlockLayout):
    heap_size = SourceBlocks.heap_size
    vector = ObservedBlockLayout.pointer_vector

    def adopt(self, inliner):
        copy_data(self, inliner, inliner.heap_base, inliner.heap_size)
        self.heap_cursor, self.allocations = inliner.heap_cursor, dict(inliner.allocations)
        self.context, self.mc_context, self.locked = inliner.context, EMIT_CONTEXT, False
        self.public = tuple(self.get(self.vector(owner + 0x3E0)[0] + 0x70, 'Q')[0] for owner in inliner.functions)
        self.put(EMIT_CONTEXT + 0xB8, 'Q', inliner.get(EMIT_CONTEXT + 0xB8, 'Q')[0])
        expressions = self.reserve(0x4000)
        self.put(EMIT_CONTEXT + 0xE8, '2Q', expressions, expressions + 0x4000)

    def describe_graph(self, blocks, source_labels):
        return super().describe_graph(blocks, self.public)

    def order(self, owner, graph, fn, describe):
        self.caller, self.inputs = owner, None
        sizes = tuple(sum(describe(row).size for row in b.code) for b in fn.blocks)
        expected = ext_tsp_inputs(fn.control_flow(), sizes, tuple(b.count for b in fn.blocks))
        indices, _ = self.run_reorder(graph, instruction_limit=8_000_000)
        ordered = place_profiled_blocks(fn, describe)
        assert self.layout_calls == [EXT_TSP, EXT_SOLVER, INSTALL, RELEASE] and self.inputs == expected
        assert tuple(fn.blocks[i].label for i in indices) == ordered.layout
        return ordered


class SplitBytes(ProfiledSplitProbe):
    def measure(self, vm, address, size, data):
        super().measure(vm, address, size, data)
        self.symbol_targets = []

    def relocate(self, vm, address, size, data):
        value, = self.get(vm.reg_read(reg.UC_X86_REG_RSP) + 0x28, 'Q')
        expr, subtract, addend, variant = self.get(value, '2QqQ')
        assert self.get(expr, 'B') == (2,) and (subtract, addend, variant) == (0, -4, 0)
        self.symbol_targets.append(self.get(expr + 0x10, 'Q')[0])
        super().relocate(vm, address, size, data)

    def target_symbols(self):
        return {self.get(ptr + 0x70, 'Q')[0]: (rva, i)
                for rva, blocks in self.block_ids.items() for ptr, i in blocks.items()}

    def record_measurement(self, vm, address, size, data):
        super().record_measurement(vm, address, size, data)
        trial = self.trials[-1]
        symbols = self.target_symbols()
        for reloc, symbol in zip(trial['branch_relocations'], self.symbol_targets, strict=True):
            reloc['target'] = symbols[symbol]
        sections, count = self.get(ASSEMBLER + 0x28, 'QI')
        trial['sections'] = []
        for section in self.get(sections, f'{count}Q'):
            chain, = self.get(section + 8, 'Q')
            fragment, = self.get(chain, 'Q')
            contents = bytearray()
            while fragment:
                assert self.get(fragment + 0x10, 'Q')[0] == len(contents)
                kind, = self.get(fragment + 0x1C, 'B')
                assert kind in (1, 5), kind
                payload, length = self.get(fragment + 0x30, '2Q')
                contents.extend(vm.mem_read(payload, length))
                fragment, = self.get(fragment, 'Q')
            trial['sections'].append(bytes(contents))
        assert tuple(map(len, trial['sections'])) == (trial['hot'], trial['cold'])[:count]


def check_trial(rva, fn, plan, native, fixed):
    tags = native['fragments']
    owned = {b.label: i for i, b in enumerate(fn.blocks)}
    physical = tuple(owned[label] for label in fn.layout)
    assert tuple(native['block_order']) == physical
    assert (plan.hot, plan.cold, plan.ranges) == (native['hot'], native['cold'], native['block_ranges'])
    positions = {label: (fragment, start) for label, fragment, (start, _) in zip(fn.layout, tags, plan.ranges, strict=True)}
    rows = {b.label: b.code for b in fn.blocks}
    branches = {label: [] for label in fn.layout}
    for branch in plan.branches:
        branches[branch.source].append(branch)
    expected, relocations = [bytearray() for _ in native['sections']], []

    def append_displacement(fragment, section, target, width):
        if target in positions and positions[target][0] == fragment:
            delta = positions[target][1] - len(section) - width
        else:
            assert width == 4
            destination = (rva, owned[target]) if target in owned else (target, 0)
            relocations.append((fragment, len(section), destination))
            delta = -4
        section.extend(delta.to_bytes(width, 'little', signed=True))

    for label in fn.layout:
        fragment, start = positions[label]
        section = expected[fragment]
        assert len(section) == start
        for row in rows[label]:
            if row.opcode == 'CALL64pcrel32' and row.operands[0][0] == SYMBOL:
                section.append(0xe8)
                append_displacement(fragment, section, row.operands[0][1], 4)
            elif not row.opcode.startswith(('JMP_', 'JCC_')):
                section.extend(fixed[row.location])
        for branch in branches[label]:
            assert len(section) == branch.offset
            conditional, width = branch.condition is not None, branch.width
            if conditional:
                op = bytes((0x70 + branch.condition,)) if width == 1 else bytes((0x0f, 0x80 + branch.condition))
            else:
                op = b'\xeb' if width == 1 else b'\xe9'
            section.extend(op)
            append_displacement(fragment, section, branch.target, width)
    assert expected == native['sections']
    observed = [(f['section'], f['instruction_offset'] + f['field'], f['target']) for f in native['branch_relocations']]
    assert all(f['kind'] == 136 for f in native['branch_relocations']) and relocations == observed
    return dict(hot=plan.hot, cold=plan.cold, block_ranges=plan.ranges,
                section_sha256=[hashlib.sha256(data).hexdigest() for data in expected],
                relocations=relocations)


def compare(image, tool):
    inliner, layout = SourceBlocks(image), InlinedBlockLayout(image)
    source = read_pair(image, tool, inliner.opcodes)
    describe = instruction_descriptor(image, source)
    fixed = {r.address: r.encoded for blocks in source.values() for b in blocks for r in b.rows}
    tagged = {b.rows[-1].address for b in source[BEGIN] if b.tail_target is not None}
    receipt = json.loads((EVIDENCE / 'packaged-tail-inlining.json').read_bytes())
    prior = {c['taken_eighths']: c for c in receipt['cases'] if c['tagged']}
    assert receipt['sha256'] == REFERENCE_SHA256
    cases = []
    for eighths, visits, arcs in measured_profiles(image, source):
        graphs = inliner.run_pair(source, visits, arcs, tagged)
        module = inline_decoded_calls(decoded_pair(image, source, visits, arcs, tagged),
                                      {rva: DirectTarget(rva) for rva in RVAS}, describe)
        layout.adopt(inliner)
        owners = dict(zip(RVAS, inliner.functions, strict=True))
        ordered = {}
        for rva, owner in owners.items():
            fn = module.functions[rva]
            assert graph_rows(fn) == graphs[rva] and graph_digest(graphs[rva]) == prior[eighths]['graph_sha256'][str(rva)]
            ordered[rva] = layout.order(owner, graphs[rva], fn, describe)
        split = SplitBytes(image)
        split.import_functions(layout, owners, extra_regions=())
        for rva, fn in ordered.items():
            assert all(split.get(b + 0xC0, 'B') == (1,) for b in split.block_ids[rva])
            plan = plan_decoded_split(fn, lambda row: describe(row).size, splittable=fn.layout)
            actual = split.run(rva)
            ids = {b.label: i for i, b in enumerate(fn.blocks)}
            block_order = [ids[label] for label in fn.layout]
            assert actual['retained'] == plan.retained and actual['final_fragments'] == plan.fragments
            assert block_order == actual['final_order']
            trials = [check_trial(rva, fn, prediction, measurement, fixed)
                      for prediction, measurement in zip(plan.measurements, actual['measured'], strict=True)]
            cases.append(dict(taken_eighths=eighths, function_rva=rva, entry_count=fn.count,
                              block_order=block_order, retained=plan.retained, fragments=plan.fragments, trials=trials))
        del split
        gc.collect()
    return dict(sha256=REFERENCE_SHA256, cases=cases,
                scope=['Five measured profiles, both admitted functions and the exact post-inline graphs from checkpoint 590',
                       'Default ExtTSP block ordering followed by the original split worker, using its default settings',
                       'Original and proposed section bytes, block ranges, relocation fields and destination symbols',
                       'Numerical bodies carried directly between these three workers; split measurements precede module linking'])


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
