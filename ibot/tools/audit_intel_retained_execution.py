"""Execute every retained code section on the original solver workloads and independent boundary cases."""

import argparse
from collections import Counter
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RIP, UC_X86_REG_RSP

from ibot.reference.ext_tsp import DEFAULT_PARAMETERS
from .audit_intel_ext_tsp_layout import COMMIT_MERGE, MERGE_PHASES, ExtTSPLayoutProbe, boundary_cases
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE, solver_inputs
from .audit_intel_retained_linked_sections import compare as link_region
from .llvm19_mc import build_encoder


def call_returns(code, placement, functions, blocks, original_base):
    """Map relocated return PCs to the source call sites used by the solver's merge observer."""
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    by_label = {r: {b.label: b for b in fn.blocks} for r, fn in functions.items()}
    returns = {}
    for block in blocks:
        pos, size = block['offset'], block['size']
        rows = by_label[block['function']][block['label']].code
        for asm, inst in zip(decoder.disasm(code[pos:pos + size], placement + pos), rows, strict=True):
            if inst.opcode == 'CALL64pcrel32':
                assert asm.mnemonic == 'call' and asm.size == 5
                returns[asm.address + asm.size] = inst.location - original_base + asm.size
    return returns


class ExecutionProbe(ExtTSPLayoutProbe):
    def __init__(self, image, extents, positions, *, code=None, placement=0, returns=None):
        super().__init__(image)
        self.translated = code is not None
        self.entries = {start: placement + positions[start] for start in extents}
        self.pcs = {placement + pos: label for label, pos in positions.items()}
        self.returns = returns or {}
        assert len(self.pcs) == len(positions)
        for start, end in extents.items():
            self.machine.hook_add(UC_HOOK_CODE, self.original_instruction, begin=start, end=end - 1)
        if self.translated:
            self.machine.mem_map(placement, (len(code) + 0xfff) & ~0xfff, UC_PROT_EXEC | UC_PROT_READ)
            self.machine.mem_write(placement, code)
            self.machine.hook_add(UC_HOOK_CODE, self.translated_instruction, begin=placement, end=placement + len(code) - 1)
            if COMMIT_MERGE in self.entries:
                pc = self.entries[COMMIT_MERGE]
                self.machine.hook_add(UC_HOOK_CODE, self.record_merge, begin=pc, end=pc)
        else:
            self.source_labels = positions.keys()

    def original_instruction(self, vm, pc, _size, _data):
        if self.translated:
            # Connect original callers to each retained function's primary entry inside this CPU model.
            if pc in self.entries:
                vm.reg_write(UC_X86_REG_RIP, self.entries[pc])
                self.entry_transfers[pc] += 1
            else:
                self.original_body_visits[pc] += 1
        elif pc in self.source_labels:
            self.trace.append(pc)

    def translated_instruction(self, _vm, pc, _size, _data):
        if pc in self.pcs:
            self.trace.append(self.pcs[pc])

    def record_merge(self, vm, pc, size, data):
        if not self.translated:
            return super().record_merge(vm, pc, size, data)
        if pc == COMMIT_MERGE and pc in self.entries:
            return
        return_pc, = self.get(vm.reg_read(UC_X86_REG_RSP), 'Q')
        self.record_merge_phase(vm, MERGE_PHASES[self.returns.get(return_pc, return_pc)])

    def run_input(self, inputs, parameters):
        self.trace, self.entry_transfers, self.original_body_visits = [], Counter(), Counter()
        return self.order(inputs, parameters)


def compare(image, encoder):
    original_base = image.OPTIONAL_HEADER.ImageBase
    sources = json.loads((EVIDENCE / 'retained-module-inlining.json').read_bytes())
    prior = json.loads((EVIDENCE / 'retained-linked-sections.json').read_bytes())
    assert sources['sha256'] == prior['sha256'] == REFERENCE_SHA256
    extents = {int(r): f['end_rva'] for r, f in sources['source'].items()}
    inputs = [(f'profile_{e}', graph, DEFAULT_PARAMETERS, expected, None) for e, graph, expected in solver_inputs(image)]
    inputs.extend(boundary_cases())
    results, runs = {}, []

    def execute(eighths, placement, code, functions, blocks):
        positions = {b['label']: b['offset'] for b in blocks}
        owners = {b['label']: b['function'] for b in blocks}
        assert len(positions) == len(blocks)
        ranges = {r: extents[r] for r in functions}
        returns = call_returns(code, placement, functions, blocks, original_base)
        baseline = ExecutionProbe(image, ranges, positions)
        translated = ExecutionProbe(image, ranges, positions, code=code, placement=placement, returns=returns)
        cases = []
        for name, graph, parameters, expected, scored in inputs:
            original = baseline.run_input(graph, parameters)
            output = translated.run_input(graph, parameters)
            assert original == output and tuple(output.order) == tuple(expected)
            assert baseline.splits == translated.splits
            if scored is not None:
                assert len(output.scored_merges) == scored
            assert translated.trace == baseline.trace and translated.trace
            assert not translated.original_body_visits and translated.entry_transfers
            recorded = dict(returned_order=output.order, merges={k: v for k, v in original._asdict().items() if k != 'order'},
                            split_merges=baseline.splits)
            previous = results.setdefault(name, recorded)
            assert previous == recorded
            counts = Counter(translated.trace)
            per_function = Counter()
            for label, n in counts.items():
                per_function[owners[label]] += n
            digest = hashlib.sha256(struct.pack(f'<{len(translated.trace)}I', *translated.trace)).hexdigest()
            cases.append(dict(input=name, block_visits=len(translated.trace), visited_blocks=sorted(counts),
                              ordered_block_trace_sha256=digest, per_function_visits=per_function,
                              entry_transfers=translated.entry_transfers))
        runs.append(dict(eighths=eighths, placement_rva=placement, code_sha256=hashlib.sha256(code).hexdigest(), cases=cases))

    observed = link_region(image, encoder, after_section=execute)
    assert json.loads(json.dumps(observed)) == prior
    for first, second in zip(runs[::2], runs[1::2], strict=True):
        assert first['eighths'] == second['eighths'] and first['cases'] == second['cases']
    workloads = {name: dict(graph=g._asdict(), parameters=asdict(p), **results[name]) for name, g, p, _, _ in inputs}
    return dict(sha256=REFERENCE_SHA256, inputs=workloads, runs=runs,
                scope=['Original Intel ExtTSP driver and graph workloads executed with the x86-64 CPU model',
                       'Five linked modules at two placements, each used on all five profile inputs and eleven independent boundary inputs',
                       'Execution is directed to the translated primary entries inside the model; external helpers and runtime fixtures are shared',
                       'Full ordered trace of retained block visits, every recorded chain merge, and exact returned solver order'])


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
