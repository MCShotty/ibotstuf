"""Count actual conditional outcomes and jumps in Intel's five linked layouts on the five training workloads."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
from capstone import x86_const as x86
import pefile
from unicorn import UC_HOOK_CODE

from .audit_intel_ext_tsp_layout import DEFAULT_PARAMETERS
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE, solver_inputs
from .audit_intel_retained_execution import ExecutionProbe, call_returns
from .audit_intel_retained_linked_sections import compare as link_region
from .llvm19_mc import build_encoder


class BranchTraffic:
    def __init__(self, probe, spans):
        self.pages = {}
        for low, high in spans:
            for page in range(low >> 12, ((high - 1) >> 12) + 1):
                self.pages.setdefault(page, []).append((low, high))
        self.cache = {}
        self.decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.decoder.detail = True
        self.probe = probe
        self.counts, self.outcomes = Counter(), Counter()
        self.pending = None
        probe.machine.hook_add(UC_HOOK_CODE, self.observe)

    def contains(self, pc):
        return any(lo <= pc < hi for lo, hi in self.pages.get(pc >> 12, ()))

    def decode(self, vm, pc, size):
        if not self.contains(pc):
            return None
        ins, = self.decoder.disasm(bytes(vm.mem_read(pc, size)), pc)
        assert ins.size == size
        if ins.group(capstone.CS_GRP_JUMP):
            direct = ins.operands[0].type == x86.X86_OP_IMM
            if ins.id == x86.X86_INS_JMP:
                kind = 'direct_jump' if direct else 'indirect_jump'
            else:
                assert direct
                kind = 'conditional'
            target = ins.operands[0].imm if direct else None
        else:
            target = None
            if ins.group(capstone.CS_GRP_CALL):
                kind = 'call'
            elif ins.group(capstone.CS_GRP_RET):
                kind = 'return'
            else:
                kind = 'nop' if ins.id == x86.X86_INS_NOP else 'ordinary'
        return size, kind, target

    def observe(self, vm, pc, size, data):
        if self.pending is not None:
            source, fall, target, kind = self.pending
            self.pending = None
            if kind == 'conditional':
                assert pc in (fall, target), (hex(source), hex(pc), hex(target), hex(fall))
                if fall == target:
                    self.outcomes['same_successor'] += 1
                elif pc == fall:
                    self.outcomes['conditional_fallthrough'] += 1
                else:
                    self.outcomes['conditional_taken'] += 1
            elif target is not None:
                assert pc == target, (hex(source), hex(pc), hex(target))
            if (kind != 'conditional' or pc != fall) and self.contains(pc):
                self.outcomes['taken_within_region'] += 1
                self.outcomes['taken_across_64_byte_lines'] += (source >> 6) != (pc >> 6)
                self.outcomes['taken_across_4_kib_pages'] += (source >> 12) != (pc >> 12)
        if pc not in self.cache:
            self.cache[pc] = self.decode(vm, pc, size)
        item = self.cache[pc]
        if item is not None:
            self.counts[pc] += 1
            width, kind, target = item
            if kind in ('conditional', 'direct_jump', 'indirect_jump'):
                self.pending = pc, pc + width, target, kind

    def run(self, graph, expected, trace_sha):
        self.counts.clear()
        self.outcomes.clear()
        result = self.probe.run_input(graph, DEFAULT_PARAMETERS)
        assert self.pending is None and tuple(result.order) == tuple(expected)
        trace = self.probe.trace
        assert hashlib.sha256(struct.pack(f'<{len(trace)}I', *trace)).hexdigest() == trace_sha
        count = Counter()
        for pc, times in self.counts.items():
            size, kind, _ = self.cache[pc]
            count[kind] += times
            count['instruction_bytes'] += size * times
        assert count['conditional'] == sum(self.outcomes[k] for k in ('conditional_taken', 'conditional_fallthrough', 'same_successor'))
        count.update(self.outcomes)
        count['instructions'] = sum(self.counts.values())
        count['taken_branches'] = count['conditional_taken'] + count['direct_jump'] + count['indirect_jump']
        fields = ('instructions', 'instruction_bytes', 'ordinary', 'nop', 'call', 'return', 'conditional',
                  'conditional_taken', 'conditional_fallthrough', 'same_successor', 'direct_jump', 'indirect_jump',
                  'taken_branches', 'taken_within_region', 'taken_across_64_byte_lines', 'taken_across_4_kib_pages')
        return {k: count[k] for k in fields}


def compare(image, encoder):
    previous = json.loads((EVIDENCE / 'retained-execution.json').read_bytes())
    linked = (EVIDENCE / 'retained-linked-sections.json').read_bytes()
    source = json.loads((EVIDENCE / 'retained-module-inlining.json').read_bytes())
    assert source['sha256'] == previous['sha256'] == REFERENCE_SHA256
    extents = {int(r): f['end_rva'] for r, f in source['source'].items()}
    original_base = image.OPTIONAL_HEADER.ImageBase
    workloads = list(solver_inputs(image))
    originals, runs = {}, []
    def execute(eighths, placement, code, functions, blocks):
        positions = {b['label']: b['offset'] for b in blocks}
        ranges = {r: extents[r] for r in functions}
        returns = call_returns(code, placement, functions, blocks, original_base)
        run, = (r for r in previous['runs'] if (r['eighths'], r['placement_rva']) == (eighths, placement))
        assert hashlib.sha256(code).hexdigest() == run['code_sha256']
        expected_traces = {r['input']: r['ordered_block_trace_sha256'] for r in run['cases']}
        if eighths not in originals:
            original = BranchTraffic(ExecutionProbe(image, ranges, positions), ranges.items())
            originals[eighths] = {e: original.run(graph, expected, expected_traces[f'profile_{e}']) for e, graph, expected in workloads}
        probe = ExecutionProbe(image, ranges, positions, code=code, placement=placement, returns=returns)
        translated = BranchTraffic(probe, ((placement, placement + len(code)),))
        outcomes = []
        for e, graph, expected in workloads:
            state = translated.run(graph, expected, expected_traces[f'profile_{e}'])
            assert not probe.original_body_visits
            baseline = originals[eighths][e]
            assert (state['call'], state['return']) == (baseline['call'], baseline['return'])
            outcomes.append(dict(input_eighths=e, source=baseline, translated=state,
                                 delta={k: v - baseline[k] for k, v in state.items() if v != baseline[k]}))
        runs.append(dict(layout_eighths=eighths, placement_rva=placement, code_sha256=run['code_sha256'],
                         functions=sorted(functions), workloads=outcomes))
    assert json.loads(json.dumps(link_region(image, encoder, after_section=execute))) == json.loads(linked)
    assert len(runs) == 10
    for near, far in zip(runs[::2], runs[1::2], strict=True):
        assert near['layout_eighths'] == far['layout_eighths'] and near['workloads'] == far['workloads']
    return dict(sha256=REFERENCE_SHA256, linked_sha256=hashlib.sha256(linked).hexdigest(), runs=runs,
                scope=['Every executed instruction in the retained source functions or the complete linked Intel code section',
                       'Every conditional direction checked against the next observed CPU instruction. Equal target and fallthrough are recorded separately',
                       'Taken branches count conditional taken outcomes and executed jumps. Calls and returns have separate counters',
                       'Line and page counts cover taken transfers whose source and destination both lie inside the measured region',
                       'Instruction bytes sum encoded instruction lengths on each execution. CPU time, branch predictions and cache misses are unmeasured'])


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
