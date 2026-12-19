"""Trace zero definitions through the selected loop, temporary layout, retirement, and linked CPU paths."""

import argparse
import gc
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile

from ibot.reference.late_vector_screen import DEVECTOR
from . import audit_intel_zlib_compilation as z
from .audit_intel_devector_pruning import AFTER_MOTION, BEFORE_MERGE, MARK_REACHABLE
from .audit_intel_devector_zero_motion import MOVE_ROW
from .audit_intel_inline_policy_pe import compile_numerical_dll
from .audit_intel_late_vector_siblings import FIXTURE, MODULE, collect_profile, compare, result_bits
from .audit_intel_profiled_table_addressing import BASES
from .audit_intel_speculative_filter_pe import trace_integer_calls
from .audit_package_mono_early_cfg import EarlyBlocks
from .llvm19_mc import build_encoder, register_parents


DE_ENTRY, DE_END = 0x177117, 0x17711c


def hardware_zeroes(folder, memory, entries, base, forms, specialized, moved):
    cases = [(name, address, value) for name, address in sorted(entries.items()) for value in (0, 1)]
    checked = trace_integer_calls(folder, memory, [(address, value) for _, address, value in cases], fixture_base=base)
    decode = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    lookup = {}
    streams = {}
    for (name, _, value), (_, path) in zip(cases, checked, strict=True):
        for pc in set(path) - lookup.keys():
            ins = next(decode.disasm(memory[pc:pc+15], pc))
            lookup[pc] = {('mov', 'r10d, 0'): 'MOV32ri', ('xor', 'r11d, r11d'): 'XOR32rr'}.get((ins.mnemonic, ins.op_str))
        stream = [lookup[pc] for pc in path if lookup[pc]]
        expected = list(reversed(forms)) * 12 if name in specialized and moved else forms * 4
        assert stream == expected, (name, value, stream, expected)
        streams[f'{name}_{value}'] = dict(total=len(stream), order_per_iteration=expected[:len(forms)])
    return streams


class MotionTrace:
    def __init__(self, machine, image, registers, owner, forms, transferred):
        self.cfg = EarlyBlocks(machine, image)
        self.owner, self.forms, self.transferred = owner, forms, transferred
        self.registers = registers
        self.stages = {}
        self.moves = 0
        machine.watch((DE_ENTRY, DE_END, AFTER_MOTION, BEFORE_MERGE, MARK_REACHABLE, MOVE_ROW), self.observe)

    def observe(self, vm, pc, size, site):
        if site == MOVE_ROW:
            self.moves += 1
            return
        if site == MARK_REACHABLE and ('moved' not in self.stages or 'retired' in self.stages):
            return
        name = {DE_ENTRY: 'entry', AFTER_MOTION: 'moved', MARK_REACHABLE: 'cut', BEFORE_MERGE: 'retired', DE_END: 'end'}[site]
        self.cfg.register_blocks()
        snapshot = self.cfg.snapshot()
        graph = snapshot['functions'][self.owner]
        rows = {}
        for label, _, _, _, count, edges, profile, ids in graph[-1]:
            forms = [snapshot['forms'][index] for index in ids]
            zeroes = []
            for opcode, _, operands in forms:
                if opcode == 'MOV32ri' and operands == ((1, self.registers['R10D']), (2, 0)):
                    zeroes.append(opcode)
                if opcode == 'XOR32rr' and operands == ((1, self.registers['R11D']),) * 3:
                    zeroes.append(opcode)
            rows[label] = dict(zeroes=zeroes, samples=count, edges=edges, edge_profiles=profile,
                               tests=[op for op, _, _ in forms if op.startswith('TEST')],
                               ends_in_jump=bool(forms and forms[-1][0] == 'JMP_1'))
        self.stages[name] = dict(layout=graph[-2], owned=list(rows), blocks=rows)

    def check(self, folder, mapped, exports, output, linked, entries, base, specialized, decisions):
        start, end = self.stages['entry'], self.stages['end']
        guard, = (label for label, row in start['blocks'].items() if row['zeroes'])
        assert start['blocks'][guard]['zeroes'] == self.forms
        expected = self.forms if self.transferred else []
        plans = [move for item in decisions.get(DEVECTOR, []) for move in item.get('zero_motion', [])]
        assert [row['opcodes'] for row in plans] == ([expected] if expected else [])
        assert self.moves == len(expected)
        if expected:
            middle, cut = self.stages['moved'], self.stages['cut']
            cold, = (b for b in start['blocks'][guard]['edges'] if not start['blocks'][b]['samples'])
            hot, = (b for b in start['blocks'][guard]['edges'] if start['blocks'][b]['samples'])
            new, = set(middle['owned']) - set(start['owned'])
            after = start['layout'].index(start['owned'][-1]) + 1
            assert middle['layout'] == [*start['layout'][:after], new, *start['layout'][after:]]
            assert middle['owned'] == [*start['owned'], new]
            assert middle['blocks'][new]['zeroes'] == expected and middle['blocks'][new]['edges'] == [cold]
            assert middle['blocks'][new]['edge_profiles'] == [(0, 0)]
            assert middle['blocks'][hot]['zeroes'] == expected[::-1] and not middle['blocks'][guard]['zeroes']
            assert cut['blocks'][guard]['edges'] == [hot] and cut['layout'] == middle['layout']
            assert set(middle['owned']) - set(end['owned']) == {cold, new}
            assert end == self.stages['retired'] and end['blocks'][hot]['zeroes'] == expected[::-1]
        else:
            assert end['blocks'][guard]['zeroes'] == self.forms
        if 'TEST8rr' in start['blocks'][guard]['tests']:
            assert self.stages['retired']['blocks'][guard]['tests'] == ['TEST8rr', 'TEST32ri']
            assert end['blocks'][guard]['tests'] == ['TEST32ri']
            assert [op for item in decisions[DEVECTOR] for _, op in item.get('removed_instructions', [])] == ['TEST8rr']
        source_cpu = hardware_zeroes(folder, mapped, exports, base, self.forms, set(), False)
        linked_cpu = hardware_zeroes(folder, mapped.ljust(output, b'\0') + linked, entries, base, self.forms,
                                     specialized, self.transferred)
        return dict(zero_motion=dict(native_moves=self.moves, layout_stages=self.stages,
                                     source_cpu=source_cpu, linked_cpu=linked_cpu))


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    cases = (
        ('one_zero', 1, False, True, 0, True, 1),
        ('two_zeroes', 2, False, True, 0, True, 1),
        ('separate_callee', 2, False, False, 0, True, 1),
        ('later_byte_read', 1, True, True, 0, False, 1),
        ('one_vector_call', 2, False, True, 1, False, 0),
    )
    modules, profiles, results = {}, {}, {}
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        tool = build_encoder(folder)
        names, _ = register_parents(tool)
        registers = {r: names.index(r) for r in ('R10D', 'R11D')}
        for name, definitions, alias, inline, vector_calls, moved, cuts in cases:
            key = definitions, alias
            if key not in modules:
                modules[key] = compile_numerical_dll(folder, cc, MODULE, FIXTURE, '', preferred_base=BASES[0],
                                  flags=(f'-DZERO_DEFINITIONS={definitions}', f'-DREAD_ZERO_ALIAS={int(alias)}'))
            bundle = modules[key]
            _, raw, _, exports = bundle
            if (key, vector_calls) not in profiles:
                profiles[key, vector_calls] = collect_profile(folder, raw, exports['driver'], 3000, vector_calls,
                                                              lambda n: result_bits(3, False, n, True))
            wire, measured = profiles[key, vector_calls]
            owner = exports['driver' if inline else 'kernel']
            forms = ['MOV32ri', 'XOR32rr'][:definitions]
            rows = []
            for base in BASES:
                rows.append(compare(folder, vendor, bundle, wire, tool, base, (DEVECTOR,), inline, expect_pair=cuts,
                                    expect_cut=cuts, inner=3, unequal=False,
                                    observe=lambda p, v: MotionTrace(p, v, registers, owner, forms, moved)))
                gc.collect()
            assert rows[0] == rows[1]
            results[name] = dict(module_sha256=z.sha(raw), profile=measured, **rows[0])
    return dict(dll_sha256=z.REFERENCE_SHA256, placements=BASES, scenarios=results)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, sort_keys=True) + '\n')
