"""Compare live register selection, spill removal, and executed stack accesses in profiled Windows PEs."""

import argparse
from collections import Counter
import gc
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import NamedTuple

import capstone
import pefile
from unicorn import x86_const as x

from ibot.reference.decoded_liveness import decoded_live_registers
from ibot.reference.late_vector_screen import DEVECTOR
from ibot.reference.late_vector_spills import selected_loop_bodies
from ibot.reference.vector_lift_operands import llvm_lift_tables
from . import audit_intel_zlib_compilation as z
from .audit_intel_devector_spills import FIND_REGISTERS, FINISH, REWRITE, VISIT
from .audit_intel_icp_live_transfer import words
from .audit_intel_inline_policy_pe import compile_numerical_dll
from .audit_intel_late_vector_siblings import MODULE, collect_profile, compare, result_bits
from .audit_intel_profiled_table_addressing import BASES
from .audit_intel_speculative_filter_pe import trace_integer_calls
from .audit_package_mono_early_cfg import EarlyBlocks, decoded
from .llvm19_mc import build_encoder, instruction_flags, register_aliases, register_parents, register_subregisters


FIXTURE = Path(__file__).with_name('fixtures') / 'late_vector_spills.S'
LIVE_IN, CHOICES = 0x393fc4, 0x394320
INITIAL_SOLVE, INITIAL_REFINE, RESOLVE, REREFINE = 0x391950, 0x391961, 0x392059, 0x39206a


class Case(NamedTuple):
    width: int = 32
    pin: int = 0
    twice: bool = False
    other: bool = False
    window: bool = False
    packed: int = 0
    inline: bool = True


def memory_paths(folder, image, entries, base, case, specialized, removals):
    tests = [(name, address, n) for name, address in sorted(entries.items()) for n in (0, 1)]
    observations = trace_integer_calls(folder, image, [(addr, n) for _, addr, n in tests], fixture_base=base)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    result, operations = {}, {}
    for (name, _, n), (_, path) in zip(tests, observations, strict=True):
        for pc in set(path) - operations.keys():
            ins = next(decoder.disasm(image[pc:pc + 15], pc))
            event = None
            if ins.mnemonic == 'mov' and ins.operands[0].type == capstone.CS_OP_MEM:
                mem = ins.operands[0].mem
                if ins.reg_name(mem.base) == 'rsp' and mem.disp == 16:
                    event = 'stack_store'
            if ins.mnemonic == 'sub' and ins.reg_name(ins.operands[0].reg) in ('r11', 'r11d'):
                operand = ins.operands[1]
                if operand.type == capstone.CS_OP_MEM:
                    assert ins.reg_name(operand.mem.base) == 'rsp' and operand.mem.disp == (24 if case.other else 16)
                    event = 'memory_subtract'
                elif operand.type == capstone.CS_OP_REG:
                    event = 'register_subtract'
            operations[pc] = event
        counts = Counter(operations[pc] for pc in path if operations[pc])
        iterations = 12 if n == 0 or name in specialized else 0
        copies = 1 + int(case.twice)
        rewritten = removals if name in specialized else 0
        assert counts['stack_store'] == counts['memory_subtract'] == iterations * (copies - rewritten)
        assert counts['register_subtract'] == iterations * rewritten
        result[f'{name}_{n}'] = dict(counts)
    return result


class SpillTrace:
    def __init__(self, machine, vendor, owner, tables, case, expected):
        self.cfg = EarlyBlocks(machine, vendor)
        self.owner, self.tables, self.case, self.expected = owner, tables, case, expected
        self.events, self.searches, self.loops = [], [], []
        self.selected, self.masks = [], []
        self.completed = False
        machine.watch((VISIT, FIND_REGISTERS, LIVE_IN, CHOICES, REWRITE, INITIAL_SOLVE, INITIAL_REFINE,
                       RESOLVE, REREFINE, FINISH), self.observe)

    def block_graph(self):
        shot = self.cfg.snapshot()
        return decoded(shot, self.cfg.preserve_nops)[self.owner][0]

    def observe(self, vm, pc, size, site):
        p = self.cfg.machine
        names, desc, aliases, subs, flags = self.tables
        labels = self.cfg.labels[self.owner]
        if site in (INITIAL_SOLVE, INITIAL_REFINE, RESOLVE, REREFINE):
            self.events.append({INITIAL_SOLVE: 'solve', INITIAL_REFINE: 'refine',
                                RESOLVE: 'resolve', REREFINE: 'refine_after_edit'}[site])
        elif site == VISIT:
            self.cfg.register_blocks()
            begin, end = p.get(vm.reg_read(x.UC_X86_REG_R12) + 0x18, '2Q')
            for ptr in range(begin, end, 8):
                loop, = p.get(ptr, 'Q')
                lo, hi = p.get(loop + 0x20, '2Q')
                self.loops.append(tuple(labels[b] for b in p.get(lo, f'{(hi-lo)//8}Q')))
            fn = self.block_graph()
            guard, = (b.label for b in fn.blocks if any(row.opcode == 'TEST32ri' for row in b.code))
            assert tuple(self.loops) == selected_loop_bodies(fn, [guard])
        elif site == FIND_REGISTERS:
            ptr, = p.get(vm.reg_read(x.UC_X86_REG_RSP) + 0x28, 'Q')
            label = labels[ptr]
            start, = p.get(vm.reg_read(x.UC_X86_REG_R8), 'I')
            stop, = p.get(vm.reg_read(x.UC_X86_REG_R9), 'I')
            fn = self.block_graph()
            masks = decoded_live_registers(fn, desc, aliases, subs, opcode_flags=flags).before[label]
            self.masks = list(masks[start+1:stop+1])
            code = next(b.code for b in fn.blocks if b.label == label)
            self.searches.append(dict(block=label, store=start, consumer=stop,
                                      window=[row.opcode for row in code[start+1:stop+1]], live_queries=[]))
        elif site == LIVE_IN:
            state, = p.get(vm.reg_read(x.UC_X86_REG_RSP) + 0x50, 'Q')
            data, size, capacity = p.get(state, 'QII')
            n, = p.get(state + 0x40, 'I')
            assert n == len(names) and size == (n + 63) // 64 <= capacity
            raw = p.get(data, f'{size}Q')
            observed = frozenset(i for i in range(n) if raw[i // 64] & (1 << (i % 64)))
            assert observed == self.masks.pop(0)
            self.searches[-1]['live_queries'].append(dict(mask_words=words(observed),
                  tracked={name: names.index(name) in observed for name in ('EAX', 'RAX', 'R10D', 'R10')}))
        elif site == CHOICES:
            assert not self.masks
            lo, hi = p.get(vm.reg_read(x.UC_X86_REG_RDI), '2Q')
            ids = p.get(lo, f'{(hi-lo)//4}I') if hi > lo else ()
            self.searches[-1]['candidate_ids'] = ids
            self.searches[-1]['candidates'] = [names[i] for i in ids]
        elif site == REWRITE:
            lo, _ = p.get(vm.reg_read(x.UC_X86_REG_R9), '2Q')
            chosen, = p.get(lo, 'I')
            assert chosen == self.searches[-1]['candidate_ids'][0]
            self.selected.append(names[chosen])
        elif site == FINISH:
            self.completed = True

    def check(self, folder, mapped, exports, output, linked, entries, base, specialized, decisions):
        actual = [s['candidates'][0] if s['candidates'] else None for s in self.searches]
        assert actual == self.expected and self.selected == [r for r in actual if r], (self.case, actual)
        assert self.completed == bool(specialized)
        expected_events = (['solve', 'refine'] + ['resolve', 'refine_after_edit'] * len(self.selected)) if specialized else []
        assert self.events == expected_events
        attempts = [row for item in decisions.get(DEVECTOR, []) for row in item.get('spill_attempts', [])]
        for guess, native in zip(attempts, self.searches, strict=True):
            assert (guess['store'], guess['consumer'], guess['available_registers']) == (
                native['store'], native['consumer'], native['candidate_ids'])
        if self.case.window:
            first, last = self.searches[0]['live_queries']
            assert first['tracked']['EAX'] and not last['tracked']['EAX']
        source = memory_paths(folder, mapped, exports, base, self.case, set(), 0)
        emitted = memory_paths(folder, mapped.ljust(output, b'\0') + linked, entries, base, self.case, specialized,
                               len(self.selected))
        return dict(spills=dict(reselected_loops=self.loops, register_searches=self.searches, rewritten_with=self.selected,
                                liveness_events=self.events, source_accesses=source, linked_accesses=emitted))


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    scenarios = {
        '32_bit': (Case(), ['EAX']),
        '64_bit': (Case(width=64, inline=False), ['RAX']),
        'eax_live': (Case(pin=1), ['R10D']),
        'both_live': (Case(pin=2), [None]),
        'two_stores': (Case(pin=1, twice=True), ['R10D', 'EAX']),
        'value_read_before_subtract': (Case(window=True), ['R10D']),
        'different_stack_slot': (Case(other=True), []),
        'one_packed_call': (Case(packed=1), []),
    }
    results = {}
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        tool = build_encoder(folder)
        names, _ = register_parents(tool)
        tables = names, llvm_lift_tables(tool)[1], register_aliases(tool)[1], register_subregisters(tool), instruction_flags(tool)
        for name, (case, chosen) in scenarios.items():
            flags = (f'-DVALUE_BITS={case.width}', f'-DPIN_EAX={case.pin}', f'-DDOUBLE_PAIR={int(case.twice)}',
                     f'-DOTHER_SLOT={int(case.other)}', f'-DWINDOW_READ={int(case.window)}')
            bundle = compile_numerical_dll(folder, cc, MODULE, FIXTURE, '', preferred_base=BASES[0], flags=flags)
            _, raw, _, exports = bundle
            wire, measured = collect_profile(folder, raw, exports['driver'], 3000, case.packed, lambda n: result_bits(3, False, n, True))
            records = []
            accepted = int(not case.packed)
            for base in BASES:
                records.append(compare(folder, vendor, bundle, wire, tool, base, (DEVECTOR,), case.inline,
                                       expect_pair=accepted, expect_cut=accepted, inner=3, unequal=False, specialized_owner='kernel',
                                       observe=lambda p, v: SpillTrace(p, v, exports['kernel'], tables, case, chosen)))
                gc.collect()
            assert records[0] == records[1]
            results[name] = dict(module_sha256=z.sha(raw), settings_source=case._asdict(), measured=measured, **records[0])
    return dict(dll_sha256=z.REFERENCE_SHA256, load_addresses=BASES, scenarios=results)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, sort_keys=True) + '\n')
