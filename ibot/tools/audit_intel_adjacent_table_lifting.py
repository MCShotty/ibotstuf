"""Verify switch-table ownership through lifting, the default passes and executed Windows code."""

import argparse
import gc
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as x

from . import audit_intel_profiled_table_addressing as f
from .audit_intel_pass_dispatch import observe_instruction_ranges

SOURCE = f.FIXTURE.with_name('profiled_adjacent_tables.S')
MODULE = 'adjacent-tables.dll'
POPULATE, LAST_SLOT, RETURN = 0x2fb7fb, 0x2fb0e0, 0x2fb800
COMPARE, REJECT = 0x166c43, 0x166ece
INPUTS = tuple(range(144))
CHECKS = INPUTS + tuple(range(0x7ffffff8, 0x80000008)) + tuple(range(0xfffffff0, 0x100000000))


def expected(n):
    return (n + (11, 23, 37, 53)[n & 3]) & 0xffffffff


def instructions(dll, vendor):
    code, spans = observe_instruction_ranges(dll, vendor, {
        'next_registered_table': (0x2fb7ae, 0x2fb800), 'bound_last_whole_word': (0x2fb0b3, 0x2fb0f8),
        'decoder_vector_size': (0x166aa0, 0x166abd), 'lifted_vector_size': (0x166c31, 0x166c4c),
        'queue_owner': (0x166ead, 0x166ed3)})
    assert code[0x2fb7b7].op_str == 'rdx, qword ptr [rcx + 0x30]' and code[POPULATE].op_str == '0x2fafb0'
    assert code[0x2fb0bf].mnemonic == 'cmovb' and code[0x2fb0dd].op_str == 'r8, rax'
    assert code[COMPARE].op_str == 'rcx, r14' and code[0x166c46].op_str == '0x166eac'
    assert code[REJECT].op_str == '0x16d7b0'
    return spans


class TableLifting:
    def __init__(self):
        self.bounds, self.sizes, self.rejections = [], [], []
        self.current = None

    def install(self, machine):
        self.machine = machine
        machine.watch((POPULATE, LAST_SLOT, RETURN, COMPARE, REJECT), self.observe)

    def observe(self, vm, pc, size, site):
        p, reg = self.machine, vm.reg_read
        frame = reg(x.UC_X86_REG_RBP)
        if site == POPULATE:
            assert self.current is None and reg(x.UC_X86_REG_R8B) == 1
            table = reg(x.UC_X86_REG_RDX) - p.loaded
            neighbor, = p.get(reg(x.UC_X86_REG_RSP) + 0x28, 'Q')
            self.current = (table, neighbor - p.loaded if neighbor else None)
        elif site == LAST_SLOT and self.current is not None:
            assert reg(x.UC_X86_REG_RAX) == 4
            self.bounds.append((*self.current, reg(x.UC_X86_REG_R8) - p.loaded))
        elif site == RETURN:
            assert self.bounds[-1][:2] == self.current
            self.current = None
        elif site == COMPARE:
            owner = p.get(frame + 0x100, 'Q')[0] - p.loaded
            jump = p.get(frame + 0x168, 'Q')[0] - p.loaded
            address = reg(x.UC_X86_REG_RSI) - p.loaded
            decoded, lifted = reg(x.UC_X86_REG_R14), reg(x.UC_X86_REG_RCX)
            assert decoded % 8 == lifted % 8 == 0
            self.sizes.append((owner, jump, address, decoded // 8, lifted // 8))
        elif site == REJECT:
            self.rejections.append(p.get(reg(x.UC_X86_REG_R8), 'Q')[0] - p.loaded)


def compare(directory, vendor, module, raw, section, exports, decoded, wire, profile, tool, loaded):
    trace = TableLifting()
    machine, native, intake = f.compiler.initialize_compiler(vendor, module, raw, section, wire, decoded, loaded,
                                                             filename=MODULE, before_replay=trace.install)
    predicted_input = f.build(module, section, decoded, wire, tool, loaded)
    graph = f.InlineGraph(machine, vendor)
    f.compare_entry(predicted_input, graph, module, loaded)
    source = native['compiler']['tables_after_frequency']
    assert predicted_input.evidence['selected'] == native['compiler']['boundary_retained']
    assert [(r['owner'], r['jump'], r['table'], r['slots']) for r in source] == [r[:4] for r in trace.sizes]
    ordered = sorted(r['table'] for r in source)
    assert [r[:2] for r in trace.bounds] == list(zip(ordered, [*ordered[1:], None], strict=True))
    bounds = {a: last for a, _, last in trace.bounds}
    for _, _, addr, decoded_slots, lifted_slots in trace.sizes:
        assert lifted_slots == min(decoded_slots, (bounds[addr] - addr) // 4 + 1)
    exclusions = [(owner, jump, original, actual) for owner, jump, _, original, actual in trace.sizes if original != actual]
    assert predicted_input.evidence.get('table_lift_exclusions', []) == exclusions
    assert trace.rejections == intake['compiler']['omitted_source_rvas'] == [r[0] for r in exclusions]
    assert predicted_input.discovery['retained_table_jumps'] == intake['compiler']['table_jumps_with_owner_at_dispatch']

    predicted = f.predict(predicted_input, tool)
    blocks, forms, order, stages, _ = predicted
    output = machine.output - loaded
    built, ranges = f.rebuild_with_ranges(module, predicted_input.discovery, blocks, order, forms, tool, loaded, output)
    settings, passes, _ = f.original_inline_dispatch(machine, vendor, tool, stages[0]['shape'], f.InlineOptions())
    original = f.verify_native_prediction(machine, vendor, module, section, predicted, built, ranges,
                                          settings=settings, observed_passes=passes)
    assert len(stages[1:]) == 13
    linked = built[-1]
    driver = exports['driver']
    entry = output + ranges[driver][0][0]
    mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=loaded)
    source_cpu, _ = f.hardware_paths(directory, mapped, driver, CHECKS, expected, fixture_base=loaded)
    linked_cpu, visits = f.hardware_paths(directory, mapped.ljust(output, b'\0') + linked, entry, CHECKS, expected,
                                         fixture_base=loaded)
    emulated = f.InstructionPaths(loaded)
    execution = f.execute(raw, loaded, entry, [(n, 0, expected(n)) for n in CHECKS], trace=emulated,
                          linked=linked, output=output)
    emulated.compare(linked_cpu)
    jumps = set(decoded[-1])
    for n, origin, path in zip(CHECKS, source_cpu.paths, linked_cpu.paths, strict=True):
        callee = exports['both'] if 'both' in exports else exports['second' if n & 2 else 'first']
        source_visits = [pc for pc in path if pc in exports.values()]
        fallback = callee not in predicted_input.functions
        assert source_visits == ([callee] if fallback else [])
        source_case, = (origin[i + 1] for i, pc in enumerate(origin[:-1]) if pc in jumps)
        assert (source_case in path) == fallback
    join = predicted_input.functions[driver].blocks[-1]
    incoming_returns = sum(n for (src, dst), n in profile.branches.items()
                           if dst == join.label and src >= min(r for name, r in exports.items() if name != 'driver'))
    return dict(registered=[r['jump'] for r in source], bounds=trace.bounds, slots=trace.sizes, omitted=trace.rejections,
                functions=order, join_rva=join.label, returns_to_join=incoming_returns, join_count=join.count,
                pass_names=[s['name'] for s in stages[1:]], linked_bytes=len(linked), linked_sha256=original['linked_sha256'],
                source_paths_sha256=source_cpu.digest(), linked_paths_sha256=linked_cpu.digest(), checked_calls=len(CHECKS),
                source_visits_in_linked={name: visits[rva] for name, rva in exports.items() if name != 'driver'},
                returns_sha256=execution['returns_sha256'])


def audit(dll, cc):
    assert f.compiler.sha(dll.read_bytes()) == f.compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    spans = instructions(dll, vendor)
    layouts = [(same, gap, 0, False, False) for same in (False, True) for gap in range(4)]
    layouts.extend(((False, 0, 0, True, False), (False, 0, 2, True, False),
                    (False, 0, 2, False, False), (False, 0, 0, False, True)))
    cases = []
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = f.build_encoder(directory)
        for same, gap, zeros, separate, cold in layouts:
            flags = (f'-DSAME_OWNER={int(same)}', f'-DGAP={gap}', f'-DEXTRA_ZERO_SLOTS={zeros}',
                     f'-DSEPARATE_TABLES={int(separate)}')
            module, raw, section, exports = f.compile_numerical_dll(directory, cc, MODULE, SOURCE, '', flags=flags,
                                                                    preferred_base=f.BASES[0])
            decoded = f.compiler.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize),
                                                    section.VirtualAddress)
            inputs = [4*n + (n & 1) for n in INPUTS] if cold else INPUTS
            wire, profile, _ = f.measure_profile(raw, module, exports, [(n, 0, expected(n)) for n in inputs],
                                                 filename=MODULE, trace_factory=f.InstructionPaths)
            profiled, _ = f.hardware_paths(directory, module.get_memory_mapped_image(), exports['driver'], inputs,
                                           expected, fixture_base=f.BASES[0])
            profile.compare(profiled)
            runs = [compare(directory, vendor, module, raw, section, exports, decoded, wire, profile, tool, base)
                    for base in f.BASES]
            first, second = runs
            assert first == second
            assert first['omitted'] == ([exports['first']] if not (same or separate or cold) else [])
            if not same and not cold:
                assert first['join_count'] == first['returns_to_join'] == len(inputs) // 2
            cases.append(dict(same_function=same, padding_bytes=gap, extra_zero_slots=zeros, separated=separate,
                              cold_neighbor=cold, pe_sha256=f.compiler.sha(raw), profile_sha256=f.compiler.sha(wire), **first))
            gc.collect()
    return dict(dll_sha256=f.compiler.REFERENCE_SHA256, load_addresses=f.BASES, instructions=spans, cases=cases,
                scope='Stock Intel compiler with modeled Windows services. PE arithmetic ran on x86-64 hardware and in emulation.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2) + '\n')
