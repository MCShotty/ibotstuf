"""Compare Intel's boolean option parser and late spill hoist from profiled PEs through CPU execution."""

import argparse
import gc
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import NamedTuple

import capstone
import pefile
from unicorn import x86_const as x

from ibot.reference.late_vector_screen import DEVECTOR
from . import audit_intel_zlib_compilation as z
from .audit_intel_devector_hoist import CANDIDATES, DONE, HOIST, INSERTION, OPTION
from .audit_intel_inline_policy_pe import compile_numerical_dll
from .audit_intel_late_vector_siblings import MODULE, collect_profile, compare, result_bits
from .audit_intel_profiled_table_addressing import BASES
from .audit_intel_speculative_filter_pe import trace_integer_calls
from .audit_package_mono_compiler_intake import STACK
from .audit_package_mono_early_cfg import EarlyBlocks
from .llvm19_mc import build_encoder


FIXTURE = Path(__file__).with_name('fixtures') / 'late_spill_hoist.S'


class Case(NamedTuple):
    option: str | None = 'true'
    pairs: int = 1
    separated: bool = False
    two_entries: bool = False
    both_warm: bool = False
    subtract_from_slot: bool = False
    packed: int = 0

    @property
    def enabled(self):
        return self.option in ('true', '1')


def parse_hoist_option(machine, value):
    obj = machine.base + OPTION - 0x80
    table, = machine.get(obj, 'Q')
    name, length = machine.get(obj + 0x10, '2Q')
    assert bytes(machine.vm.mem_read(name, length)) == b'de-vector-do-hoist'
    assert machine.get(obj + 8, 'H') == machine.get(obj + 0x80, 'B') == (0,)
    occurrence, = machine.get(table + 9 * 8, 'Q')
    if value is not None:
        raw = value.encode('ascii')
        text, view = machine.reserve(len(raw) + 1), machine.reserve(16)
        machine.vm.mem_write(text, raw + b'\0')
        machine.put(view, '2Q', text, len(raw))
        saved = machine.vm.context_save()
        try:
            machine.vm.reg_write(x.UC_X86_REG_R9, view)
            machine.put(STACK + 0x10008 + 0x28, 'Q', 0)
            assert machine.call(occurrence - machine.base, obj, 1, obj + 0x10) & 0xff == 0
        finally:
            machine.vm.context_restore(saved)
    count, = machine.get(obj + 8, 'H')
    enabled, = machine.get(obj + 0x80, 'B')
    assert count == int(value is not None) and enabled == int(value in ('true', '1'))
    return dict(name='de-vector-do-hoist', argument=value, occurrence_method_rva=occurrence-machine.base,
                occurrences=count, value=enabled)


def store_paths(folder, memory, entries, base, case, specialized, moved):
    tests = [(name, addr, n) for name, addr in sorted(entries.items()) for n in range(4)]
    cpu = trace_integer_calls(folder, memory, [(addr, n) for _, addr, n in tests], fixture_base=base)
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    dis.detail = True
    result, offsets = {}, {}
    for (name, _, n), (_, path) in zip(tests, cpu, strict=True):
        for pc in set(path) - offsets.keys():
            ins = next(dis.disasm(memory[pc:pc + 15], pc))
            offset = 0
            if (ins.mnemonic == 'mov' and ins.operands[0].type == capstone.CS_OP_MEM
                    and ins.operands[1].type == capstone.CS_OP_REG):
                mem = ins.operands[0].mem
                if ins.reg_name(mem.base) == 'rsp' and mem.disp in (16, 32):
                    offset = mem.disp
            offsets[pc] = offset
        sequence = [offsets[pc] for pc in path if offsets[pc]]
        slots = [16, 32][:case.pairs]
        expected = [] if n & 1 else slots * 12
        if name in specialized:
            once = [] if case.two_entries and not case.both_warm and n & 2 else list(reversed(moved))
            repeated = [] if case.subtract_from_slot else [s for s in slots if s not in moved]
            expected = once + repeated * 12
        assert sequence == expected, (name, n, sequence, expected)
        result[f'{name}_{n}'] = sequence
    return result


class HoistTrace:
    def __init__(self, machine, vendor, owner, case, expected_moves):
        self.cfg = EarlyBlocks(machine, vendor)
        self.owner, self.case, self.moves = owner, case, expected_moves
        self.option = parse_hoist_option(machine, case.option)
        self.before = self.after = self.outside = self.insertion = None
        machine.watch((HOIST, CANDIDATES, INSERTION, DONE), self.observe)

    def snapshot(self):
        self.cfg.register_blocks()
        shot = self.cfg.snapshot()
        graph = shot['functions'][self.owner]
        code = {b[0]: [shot['forms'][i] for i in b[-1]] for b in graph[-1]}
        return graph[-2], [(b[0], b[4], b[5], b[6]) for b in graph[-1]], code

    def observe(self, vm, pc, size, site):
        if site == HOIST:
            self.before = self.snapshot()
        elif site == CANDIDATES:
            lo, hi = (vm.reg_read(r) for r in (x.UC_X86_REG_RBX, x.UC_X86_REG_RDI))
            labels = self.cfg.labels[self.owner]
            self.outside = [labels[b] for b in self.cfg.machine.get(lo, f'{(hi-lo)//8}Q')] if hi > lo else []
        elif site == INSERTION:
            self.insertion = vm.reg_read(x.UC_X86_REG_R12D)
        else:
            self.after = self.snapshot()

    def check(self, folder, mapped, exports, output, linked, entries, base, specialized, decisions):
        plans = [item['spill_hoist'] for item in decisions.get(DEVECTOR, []) if 'spill_hoist' in item]
        assert (self.before is not None) == (self.after is not None) == bool(specialized)
        if self.case.enabled and specialized:
            plan, = plans
            assert len(plan['moved']) == len(self.moves)
            assert len(plan['outside_predecessors']) == len(self.outside) == (2 if self.case.both_warm else 1)
            assert plan.get('insertion') == self.insertion
        else:
            assert not plans and self.outside is self.insertion is None
        if self.moves:
            dest, = self.outside
            layout, graph, before = self.before
            assert self.after[:2] == (layout, graph)
            code = {b: list(rows) for b, rows in before.items()}
            for slot in self.moves:
                source, i = next((b, i) for b, rows in code.items() for i in range(len(rows) - 1)
                                 if b != dest and rows[i][0] == 'MOV32rm' and rows[i+1][0] == 'MOV32mr'
                                 and rows[i+1][2][3] == (2, slot))
                code[dest][self.insertion:self.insertion] = code[source][i:i+2]
                del code[source][i:i+2]
            assert code == self.after[2]
        else:
            assert self.before == self.after
        source = store_paths(folder, mapped, exports, base, self.case, set(), [])
        emitted = store_paths(folder, mapped.ljust(output, b'\0') + linked, entries, base, self.case, specialized, self.moves)
        return dict(hoist=dict(option=self.option, outside_predecessors=self.outside, insertion=self.insertion,
                               moved_stack_offsets=self.moves, source_store_offsets=source, linked_store_offsets=emitted))


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    scenarios = {
        'one_warm_entry': (Case(two_entries=True), [16]),
        'two_warm_entries': (Case(two_entries=True, both_warm=True), []),
        'store_already_removed': (Case(subtract_from_slot=True), []),
        'one_packed_call': (Case(packed=1), []),
        'native_default': (Case(option=None), []),
        'explicit_false': (Case(option='false'), []),
        'numeric_false': (Case(option='0'), []),
        'one_pair': (Case(), [16]),
        'adjacent_pairs': (Case(pairs=2), [16]),
        'separated_pairs': (Case(option='1', pairs=2, separated=True), [16, 32]),
    }
    results, modules, profiles = {}, {}, {}
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        tool = build_encoder(folder)
        for name, (case, moves) in scenarios.items():
            flags = (f'-DPAIRS={case.pairs}', f'-DSEPARATE={int(case.separated)}', f'-DTWO_ENTRIES={int(case.two_entries)}',
                     f'-DSPILL_CONSUMER={int(case.subtract_from_slot)}')
            if flags not in modules:
                modules[flags] = compile_numerical_dll(folder, cc, MODULE, FIXTURE, '', preferred_base=BASES[0], flags=flags)
            bundle = modules[flags]
            _, raw, _, exports = bundle
            key = flags, case.packed, case.both_warm
            if key not in profiles:
                inputs = [(2 if case.both_warm and i % 2 else 0) | int(i < case.packed) for i in range(3000)]
                profiles[key] = collect_profile(folder, raw, exports['driver'], len(inputs), case.packed,
                                                lambda n: result_bits(3, False, n & 1, True), inputs=inputs)
            wire, measured = profiles[key]
            records = []
            active = int(not case.packed)
            for base in BASES:
                records.append(compare(folder, vendor, bundle, wire, tool, base, (DEVECTOR,), True, expect_pair=active,
                                       expect_cut=active, inner=3, unequal=False, specialized_owner='kernel',
                                       devector_hoist=case.enabled, alternate_entry_bit=2 if case.two_entries else 0,
                                       observe=lambda p, v: HoistTrace(p, v, exports['kernel'], case, moves)))
                gc.collect()
            assert records[0] == records[1]
            results[name] = dict(module_sha256=z.sha(raw), source_settings=case._asdict(), measured=measured, **records[0])
    assert len({results[k]['linked_sha256'] for k in ('native_default', 'explicit_false', 'numeric_false')}) == 1
    return dict(dll_sha256=z.REFERENCE_SHA256, load_addresses=BASES, scenarios=results)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, sort_keys=True) + '\n')
