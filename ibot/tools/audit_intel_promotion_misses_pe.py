"""Follow measured Windows branch frequencies and controlled miss counts through Intel's selector and linked code."""

import argparse
from collections import Counter
import gc
from hashlib import sha512
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import x86_const as x

from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.reference.indirect_call_module import promote_module_calls
from ibot.reference.promotion import PromotionOptions
from . import audit_intel_promotion_options_pe as freq
from . import audit_intel_zlib_compilation as compiler
from .audit_intel_dispatched_call_promotion import NativePromotedInlining, check_equal, relabel
from .audit_intel_icp_targets import OPTIONS as INTEL_OPTIONS


OPTIONS = dict(freq.OPTIONS)
for field, index in (('minimum_miss_percent', 8), ('use_mispredicts', 9)):
    name, _, _, rva, default, width = INTEL_OPTIONS[index]
    OPTIONS[field] = (name, rva, bool(default) if width == 1 else default)

CALL_COUNTS = (200, 120, 44, 24, 12)
CALL_MISSES = (1, 2, 30, 15, 10)
CASE_COUNTS = (50, 25, 12, 6, 3, 2, 1, 1)
INPUTS = tuple(n for n, count in enumerate(CALL_COUNTS) for _ in range(count)) + tuple(
    (n << 4) | 8 for n, count in enumerate(CASE_COUNTS) for _ in range(count)) + tuple(range(256, 288))


def miss(percent, **options):
    return dict(use_mispredicts=True, minimum_miss_percent=percent, **options)


# The third column is the value the original selector returns, before the index builder runs.
HOT = (
    ('stock', {}, 3, (0, 1, 2)),
    ('frequency_at_18', dict(minimum_miss_percent=18), 3, (0, 1, 2)),
    ('frequency_at_19', dict(minimum_miss_percent=19), 0, ()),
    ('miss_zero', miss(0), 0, ()),
    ('miss_one', miss(1), 1, (0,)),
    ('miss_six', miss(6), 2, (0, 1)),
    ('miss_seven', miss(7), 3, (0, 1, 2)),
    ('miss_eighteen', miss(18), 3, (0, 1, 2)),
    ('miss_nineteen', miss(19), 0, ()),
    ('miss_nineteen_four_trials', miss(19, jump_table_limit=4), 4, (0, 1, 2, 3)),
    ('miss_six_strict_frequencies', miss(6, jump_table_total_percent=100, jump_table_remaining_percent=100), 2, (0, 1)),
)
COLD = (
    ('frequency_three_trials', dict(minimum_miss_percent=1), 0, ()),
    ('frequency_four_trials', dict(minimum_miss_percent=6, general_limit=4), 4, (0, 1, 2, 3)),
    ('miss_three_trials', miss(1), 0, ()),
    ('miss_four_trials', miss(1, general_limit=4), 4, (0, 1, 2, 3)),
    ('miss_seven_four_trials', miss(7, general_limit=4), 0, ()),
    ('miss_nine_five_trials', miss(9, general_limit=5), 5, (0, 1, 2, 3, 4)),
)
SHARED_FIRST = (
    ('stock', {}, 3, ()), ('miss_one', miss(1), 1, (0, 7)),
    ('miss_six', miss(6), 2, (0, 7)), ('miss_seven', miss(7), 3, (0, 1, 7)),
)
SHARED_SECOND = (
    ('stock', {}, 3, ()), ('miss_one', miss(1), 1, (0,)),
    ('miss_six', miss(6), 2, (0, 1, 7)), ('miss_seven', miss(7), 3, (0, 1, 7)),
)


def observe_selector(machine, rows):
    def observe(vm, pc, size, site):
        if site == 0x3533a0:
            rows.append(dict(transfer='switch' if vm.reg_read(x.UC_X86_REG_R9) else 'call'))
        elif site == 0x354641:
            rows[-1]['selected'] = vm.reg_read(x.UC_X86_REG_RAX)
        elif site == 0x35350c:
            rows[-1]['selector'] = 'miss'
        elif site == 0x35391a:
            rows[-1]['selector'] = 'frequency'
        else:
            bits = vm.reg_read(x.UC_X86_REG_XMM6) & 0xffffffffffffffff
            rows[-1]['observed_miss_percentage'], = struct.unpack('<d', struct.pack('<Q', bits))

    machine.watch((0x3533a0, 0x35350c, 0x35391a, 0x353673, 0x354179, 0x354641), observe)


def indices_reading_table(trace, image):
    loads = set()
    for pc in trace.instructions:
        insn, = trace.decode.disasm(image[pc:pc+15], pc, count=1)
        if (insn.id == capstone.x86.X86_INS_MOVSXD and insn.operands[1].type == capstone.x86.X86_OP_MEM
                and insn.operands[1].mem.scale == 4):
            loads.add(pc)
    read = []
    for n, path in zip(freq.TRACE_INPUTS, trace.paths, strict=True):
        count = sum(pc in loads for pc in path)
        if count:
            assert count == 1 and n & 8 and n >> 4 < 8
            read.append(n >> 4)
    return read


def emitted_profile(raw, exports, module, expected, switch_misses):
    _, paths, measured = freq.measure_profile(raw, module, exports, [(n, 0, expected(n)) for n in INPUTS],
                                             filename=freq.MODULE, trace_factory=freq.InstructionPaths)
    callbacks = tuple(exports[f'f{i}'] for i in range(5))
    table, = (s.VirtualAddress for s in module.sections if s.Name.rstrip(b'\0') == b'.rdata')
    slots = tuple(table + d for d in struct.unpack('<8i', module.get_data(table, 32)))
    destinations = tuple(dict.fromkeys(slots))
    call, = {pc for pc, dst in paths.branches if dst == callbacks[0] and all((pc, t) in paths.branches for t in callbacks)}
    jump, = {pc for pc, dst in paths.branches if dst == slots[0] and all((pc, t) in paths.branches for t in destinations)}
    counts = Counter()
    for target, count in zip(slots, CASE_COUNTS, strict=True):
        counts[target] += count
    assert tuple(paths.branches[call, dst] for dst in callbacks) == CALL_COUNTS
    assert all(paths.branches[jump, dst] == counts[dst] for dst in destinations)
    misses = {(call, dst): m for dst, m in zip(callbacks, CALL_MISSES, strict=True)}
    misses.update(((jump, dst), m) for dst, m in zip(destinations, switch_misses, strict=True))
    records = [(pc, dst, n, misses.get((pc, dst), 0)) for pc, dst, n, _ in measured['branches']]
    assert all(0 <= m <= n for _, _, n, m in records)
    wire = write_file_hash_profile(freq.MODULE, sha512(raw).digest(), records, measured['ranges'])
    return wire, paths, call, jump, slots


def audit_case(directory, vendor, cc, tool, shared, switch_misses, policies):
    flags = () if shared is None else (f'-DSHARED_LAST_CASE=.Lc{shared}',)
    module, raw, text, exports = freq.compile_numerical_dll(directory, cc, freq.MODULE, freq.FIXTURE, '',
                                                           flags=flags, preferred_base=freq.BASES[0])
    decoded = compiler.independent_decode(module.get_data(text.VirtualAddress, text.Misc_VirtualSize), text.VirtualAddress)

    def expected(n):
        if shared is not None and not n & 256 and n & 8 and ((n >> 4) & 15) == 7:
            return ((13 * (n >> 4) + 7 + freq.OFFSETS[shared]) ^ 0x10203) & 0xffffffff
        return freq.expected(n)

    wire, paths, call, jump, slots = emitted_profile(raw, exports, module, expected, switch_misses)
    cases = {name: dict(parsed_values=changed, runs=[]) for name, changed, _, _ in policies}
    registrations = None
    for base in freq.BASES:
        mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=base)
        hardware, _ = freq.hardware_paths(directory, mapped, exports['driver'], INPUTS, expected, fixture_base=base)
        paths.compare(hardware)
        assert freq.executed_guards(directory, mapped, exports['driver'], base, exports['f5'], expected)[:2] == ([], [])
        returns = freq.check_values(directory, mapped, exports['driver'], base, expected)
        source = freq.build(module, text, decoded, wire, tool, base)
        assert source.image_switches[jump].targets == slots
        assert tuple((source.symbols[t.symbol].function, t.count, t.misses) for t in source.profiles[call]) == tuple(
            (exports[f'f{i}'], n, 0) for i, n in enumerate(CALL_COUNTS))
        assert all(t.misses == 0 for t in source.profiles[jump])
        block, = (b for b in source.functions[exports['choose']].blocks if b.dynamic_branch)
        assert tuple((e.target, e.misses) for e in block.successors) == tuple(zip(dict.fromkeys(slots), switch_misses, strict=True))
        for name, changed, selected, guarded in policies:
            rows = []
            reads = []

            def configure(machine, settings):
                options = freq.configure(machine, settings, registered=OPTIONS)
                observe_selector(machine, rows)
                return options

            options, result = freq.compare(directory, vendor, module, raw, text, exports, wire, decoded, tool, base,
                                           source, changed, False, configure_compiler=configure, expected_result=expected,
                                           observe_paths=lambda trace, image: reads.extend(indices_reading_table(trace, image)))
            if registrations is None:
                registrations = options
            assert options == registrations
            assert tuple(row['transfer'] for row in rows) == ('call', 'switch')
            assert {row['selector'] for row in rows} == {'miss' if changed.get('use_mispredicts') else 'frequency'}
            call_targets = 2 if not changed else 0
            assert (rows[0]['selected'], rows[1]['selected']) == (call_targets, selected), (name, rows)
            assert rows[0]['observed_miss_percentage'] == 0 and result['returns_sha256'] == returns
            assert result['guarded_callbacks'] == list(range(call_targets)) and result['guarded_switch_indices'] == list(guarded)
            assert reads == [i for i in range(8) if changed.get('use_mispredicts') or i not in guarded], (name, reads)
            result['indices_reading_table'] = reads
            result['native_selectors'] = rows
            cases[name]['runs'].append(result)
            gc.collect()
    for case in cases.values():
        a, b = case['runs']
        assert all(a[k] == b[k] for k in a.keys() - {'load_address', 'linked_sha256'})
    return registrations, dict(pe_sha256=compiler.sha(raw), profile_sha256=compiler.sha(wire), case_target_rvas=slots,
                               switch_edge_misses=switch_misses, cases=cases)


def decoded_call_profiles(vendor):
    """Compare ordinary calls carrying explicit miss counts at pass entry, including their retained annotations."""
    machine = NativePromotedInlining(vendor)
    runs = []
    for threshold, use in ((1, False), (1, True), (5, True), (0, True)):
        machine.fixture('numeric', False)
        before = machine.snapshot()
        options = PromotionOptions(minimum_miss_percent=threshold, use_mispredicts=use)
        pred = promote_module_calls(before, machine.raw_profiles, machine.tags, options=options)
        machine.promote(99, False, False, option_values={OPTIONS['minimum_miss_percent'][0]: threshold,
                                                         OPTIONS['use_mispredicts'][0]: use})
        labels, sites = {}, {}
        for site, targets in pred.targets.items():
            block = next(b for b in before[site.function].blocks if b.label == site.block)
            location = block.code[site.index].location
            sites[location] = len(targets)
            if site in pred.generated:
                labels.update(zip(pred.generated[site], machine.rewrites[location], strict=True))
        check_equal(relabel(pred.functions, labels), machine.snapshot(), (threshold, use))
        runs.append(dict(minimum_miss_percent=threshold, use_mispredicts=use, selected_targets=sorted(sites.items()),
                         rewritten_sites=sorted(machine.rewrites)))
    return runs


def audit(dll, cc):
    assert compiler.sha(dll.read_bytes()) == compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    workloads, options = {}, None
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = freq.build_encoder(directory)
        llvm = subprocess.check_output([tool, '--version'], text=True).strip()
        assert llvm == '19.1.7'
        for name, shared, misses, policies in (
            ('distinct_hot', None, (1, 5, 12, 4, 3, 2, 1, 1), HOT),
            ('distinct_cold', None, (0, 0, 0, 6, 3, 2, 1, 1), COLD),
            ('shared_first', 0, (1, 5, 12, 4, 3, 2, 1), SHARED_FIRST),
            ('shared_second', 1, (1, 5, 12, 4, 3, 2, 1), SHARED_SECOND),
        ):
            current, workloads[name] = audit_case(directory, vendor, cc, tool, shared, misses, policies)
            if options is None:
                options = current
            assert current == options
    return dict(dll_sha256=compiler.REFERENCE_SHA256, llvm_version=llvm,
                compiler=subprocess.check_output([cc, '--version'], text=True).splitlines()[0], original_options=options,
                training_calls=len(INPUTS), callback_samples=CALL_COUNTS, switch_index_samples=CASE_COUNTS,
                supplied_callback_misses=CALL_MISSES, learned_callback_misses=[0]*5, checked_returns_per_image=len(freq.CHECK_INPUTS),
                miss_source='Branch counts and ranges were measured on the fixture. Branch-miss fields were assigned for the comparison.',
                workloads=workloads, decoded_calls=decoded_call_profiles(vendor))


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2) + '\n')
