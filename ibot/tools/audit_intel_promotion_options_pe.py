"""Check Intel's promotion frequency options against compiled and executed Windows call and switch paths."""

import argparse
from dataclasses import asdict, replace
import gc
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import x86_const as x

from ibot.reference.promotion import PromotionOptions
from . import audit_intel_zlib_compilation as compiler
from .audit_intel_icp_selection import PERCENTAGE
from .audit_intel_icp_targets import OPTIONS as REGISTERED_OPTIONS
from .audit_intel_inline_policy_pe import InstructionPaths, compile_numerical_dll, hardware_paths
from .audit_intel_profiled_table_addressing import BASES, OFFSETS, expected as switch_result
from .audit_intel_register_tail import measure_profile
from .audit_intel_speculative_filter_pe import integer_call_values
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_compiler_intake import STACK
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build


FIXTURE = Path(__file__).with_name('fixtures') / 'profiled_promotion_thresholds.S'
MODULE = 'promotion-thresholds.dll'
FIELDS = ('minimum_block_count', 'general_limit', 'call_limit', 'jump_table_limit', 'call_total_percent',
          'call_remaining_percent', 'jump_table_total_percent', 'jump_table_remaining_percent')
OPTIONS = {'site_percentage': ('icp-top-callsites', PERCENTAGE, 99),
           **{field: (name, rva, default) for field, (name, _, _, rva, default, width)
              in zip(FIELDS, REGISTERED_OPTIONS[:8], strict=True) if width == 4}}
TRACE_INPUTS = (*range(8), *((n << 4) | 8 for n in range(16)), 256)
CHECK_INPUTS = (*range(512), *range(0x7ffffff0, 0x80000010), *range(0xfffffff0, 0x100000000))


def expected(n):
    def callback(i):
        return ((2 * i + 3) * n + OFFSETS[i]) ^ 0x12345

    if n & 256:
        return sum(callback(i) for i in range(5)) & 0xffffffff
    if n & 8:
        return switch_result(n >> 4)
    return callback(min(n & 7, 5)) & 0xffffffff


def configure(machine, changed, *, registered=OPTIONS):
    """Submit each supplied value to the original registered LLVM option's occurrence method."""
    defaults = asdict(PromotionOptions())
    assert changed.keys() <= registered.keys() <= defaults.keys()
    settings = {}
    for field, (spelling, rva, default) in registered.items():
        fmt = 'B' if isinstance(default, bool) else 'I'
        obj = machine.base + rva - 0x80
        table, = machine.get(obj, 'Q')
        name, length = machine.get(obj + 0x10, '2Q')
        assert bytes(machine.vm.mem_read(name, length)) == spelling.encode('ascii')
        assert machine.get(obj + 8, 'H') == (0,) and machine.get(obj + 0x80, fmt) == (default,)
        assert default == defaults[field]
        occurrence, = machine.get(table + 9 * 8, 'Q')
        if field in changed:
            raw = str(changed[field]).lower().encode('ascii')
            argument, view = machine.reserve(len(raw) + 1), machine.reserve(16)
            machine.vm.mem_write(argument, raw + b'\0')
            machine.put(view, '2Q', argument, len(raw))
            saved = machine.vm.context_save()
            try:
                machine.vm.reg_write(x.UC_X86_REG_R9, view)
                machine.put(STACK + 0x10008 + 0x28, 'Q', 0)
                assert machine.call(occurrence - machine.base, obj, 1, obj + 0x10) & 0xff == 0
            finally:
                machine.vm.context_restore(saved)
        count, = machine.get(obj + 8, 'H')
        value, = machine.get(obj + 0x80, fmt)
        assert count == int(field in changed) and value == changed.get(field, default)
        settings[field] = dict(name=spelling, variable_rva=rva, parser_rva=occurrence-machine.base, default=default)
    return settings


def executed_guards(directory, image, entry, loaded, unseen_callback, expected_result=expected, *, observe_paths=None):
    trace, _ = hardware_paths(directory, image, entry, TRACE_INPUTS, expected_result, fixture_base=loaded)
    if observe_paths is not None:
        observe_paths(trace, image)
    indirect = {}
    for pc in trace.instructions:
        insn, = trace.decode.disasm(image[pc:pc+15], pc, count=1)
        if insn.mnemonic in ('call', 'jmp') and insn.operands[0].type != capstone.x86.X86_OP_IMM:
            indirect[pc] = insn.mnemonic
    calls, switches = [], []
    for n, path in zip(TRACE_INPUTS, trace.paths, strict=True):
        assert path.count(unseen_callback) == int(5 <= n <= 7)
        transfers = [indirect[pc] for pc in path if pc in indirect]
        if n < 8:
            assert transfers in ([], ['call']), (n, transfers)
            if not transfers:
                calls.append(n)
        elif n & 8 and n >> 4 < 8:
            assert transfers in ([], ['jmp']), (n, transfers)
            if not transfers:
                switches.append(n >> 4)
        else:
            assert not transfers, (n, transfers)
    return calls, switches, trace.digest()


def check_values(directory, image, entry, loaded, expected_result=expected):
    values = integer_call_values(directory, image, ((entry, n) for n in CHECK_INPUTS), fixture_base=loaded)
    assert values == tuple(map(expected_result, CHECK_INPUTS))
    return compiler.sha(struct.pack(f'<{len(values)}I', *values))


# Each expected prefix is counted from the actual indirect transfers the CPU executes.
CASES = (
    ('stock', {}, 2, 3),
    ('explicit_defaults', {k: getattr(PromotionOptions(), k) for k in OPTIONS}, 2, 3),
    ('budget_80', dict(site_percentage=80), 2, 0),
    ('budget_81', dict(site_percentage=81), 2, 3),
    ('budget_disabled', dict(site_percentage=0), 2, 3),
    ('minimum_101', dict(minimum_block_count=101), 2, 0),
    ('minimum_400', dict(minimum_block_count=400), 2, 0),
    ('minimum_401', dict(minimum_block_count=401), 0, 0),
    ('global_one', dict(general_limit=1), 1, 1),
    ('global_four', dict(general_limit=4), 2, 4),
    ('separate_limits', dict(general_limit=2, call_limit=1, jump_table_limit=4), 1, 4),
    ('call_total_31', dict(call_total_percent=31), 1, 3),
    ('call_remaining_51', dict(call_remaining_percent=51), 0, 3),
    ('switch_total_26', dict(jump_table_total_percent=26), 2, 1),
    ('switch_remaining_51', dict(jump_table_remaining_percent=51), 2, 0),
    ('open_frequencies', dict(call_total_percent=0, call_remaining_percent=0, jump_table_total_percent=0,
                              jump_table_remaining_percent=0), 3, 3),
    ('all_targets', dict(general_limit=0, call_total_percent=0, call_remaining_percent=0,
                         jump_table_total_percent=0, jump_table_remaining_percent=0), 5, 8),
)


SHORT_CASES = (
    ('stock', {}, 0, 0),
    ('minimum_41', dict(minimum_block_count=41), 0, 0),
    ('minimum_40', dict(minimum_block_count=40), 2, 0),
    ('minimum_33', dict(minimum_block_count=33), 2, 0),
    ('minimum_32', dict(minimum_block_count=32), 2, 3),
)


def compare(directory, vendor, module, raw, text, exports, wire, decoded, tool, loaded, source, changed, report_cold,
            *, configure_compiler=configure, expected_result=expected, observe_paths=None):
    machine, native, _ = compiler.initialize_compiler(vendor, module, raw, text, wire, decoded, loaded, filename=MODULE)
    compare_entry(source, InlineGraph(machine, vendor), module, loaded)
    assert source.evidence['selected'] == native['filters']['frequency_retained']
    options = configure_compiler(machine, changed)
    predicted = predict(source, tool, promotion_options=replace(PromotionOptions(), **changed), report_cold_sites=report_cold)
    blocks, forms, order, stages, decisions = predicted
    output = machine.output - loaded
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output)
    original = verify_native_prediction(machine, vendor, module, text, predicted, built, ranges)
    assert len(stages[1:]) == 13
    entry = output + ranges[exports['driver']][0][0]
    linked = built[-1]
    mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=loaded).ljust(output, b'\0') + linked
    calls, switches, paths = executed_guards(directory, mapped, entry, loaded, exports['f5'], expected_result,
                                            observe_paths=observe_paths)
    return options, dict(load_address=loaded, pass_count=len(stages)-1, promotion=decisions['indirect_transfers'],
                         inlined_calls=decisions['inlined_sites'], guarded_callbacks=calls, guarded_switch_indices=switches,
                         linked_bytes=len(linked), linked_sha256=original['linked_sha256'], paths_sha256=paths,
                         returns_sha256=check_values(directory, mapped, entry, loaded, expected_result))


def check_profile(source, exports, trace, call_counts, switch_counts):
    (call_block, call), = ((b, row) for b in source.functions[exports['driver']].blocks for row in b.code
                           if row.opcode == 'CALL64r')
    switch_block, = (b for b in source.functions[exports['choose']].blocks if b.dynamic_branch)
    switch = switch_block.code[-1]
    callbacks = [exports[f'f{i}'] for i in range(5)]
    arms = source.image_switches[switch.location].targets
    assert [trace.branches[call.location, target] for target in callbacks] == list(call_counts)
    assert [trace.branches[switch.location, target] for target in arms] == list(switch_counts)
    assert (call_block.count, switch_block.count) == (sum(call_counts), sum(switch_counts))
    assert exports['f5'] not in source.functions and trace.branches[call.location, exports['f5']] == 0


def audit(dll, cc):
    assert compiler.sha(dll.read_bytes()) == compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    results, registrations = {}, None
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = build_encoder(directory)
        llvm = subprocess.check_output([tool, '--version'], text=True).strip()
        assert llvm == '19.1.7'
        module, raw, text, exports = compile_numerical_dll(directory, cc, MODULE, FIXTURE, '', preferred_base=BASES[0])
        decoded = compiler.independent_decode(module.get_data(text.VirtualAddress, text.Misc_VirtualSize), text.VirtualAddress)
        for population, call_counts, switch_counts, policies in (
            ('full', (200, 120, 44, 24, 12), (50, 25, 12, 6, 3, 2, 1, 1), CASES),
            ('short', (20, 12, 5, 2, 1), (14, 7, 4, 2, 2, 1, 1, 1), SHORT_CASES),
        ):
            inputs = tuple(n for n, count in enumerate(call_counts) for _ in range(count)) + tuple(
                (n << 4) | 8 for n, count in enumerate(switch_counts) for _ in range(count)) + tuple(range(256, 288))
            wire, trace, _ = measure_profile(raw, module, exports, [(n, 0, expected(n)) for n in inputs],
                                             filename=MODULE, trace_factory=InstructionPaths)
            cases = {name: dict(parsed_values=changed, runs=[]) for name, changed, _, _ in policies}
            for loaded in BASES:
                mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=loaded)
                hardware, _ = hardware_paths(directory, mapped, exports['driver'], inputs, expected, fixture_base=loaded)
                trace.compare(hardware)
                assert executed_guards(directory, mapped, exports['driver'], loaded, exports['f5'])[:2] == ([], [])
                numerics = check_values(directory, mapped, exports['driver'], loaded)
                source = build(module, text, decoded, wire, tool, loaded)
                check_profile(source, exports, trace, call_counts, switch_counts)
                for name, changed, call_count, switch_count in policies:
                    options, result = compare(directory, vendor, module, raw, text, exports, wire, decoded, tool, loaded,
                                              source, changed, population == 'short')
                    if registrations is None:
                        registrations = options
                    assert options == registrations
                    assert result['guarded_callbacks'] == list(range(call_count)), (name, result)
                    assert result['guarded_switch_indices'] == list(range(switch_count)), (name, result)
                    assert result['returns_sha256'] == numerics
                    cases[name]['runs'].append(result)
                    gc.collect()
            for case in cases.values():
                first, second = case['runs']
                assert all(first[k] == second[k] for k in first.keys() - {'load_address', 'linked_sha256'})
            results[population] = dict(profile_sha256=compiler.sha(wire), training_calls=len(inputs),
                                       callback_samples=call_counts, switch_samples=switch_counts, cases=cases)
    full = results['full']['cases']
    assert [r['linked_sha256'] for r in full['stock']['runs']] == [r['linked_sha256'] for r in full['explicit_defaults']['runs']]
    return dict(dll_sha256=compiler.REFERENCE_SHA256, llvm_version=llvm,
                compiler=subprocess.check_output([cc, '--version'], text=True).splitlines()[0],
                pe_sha256=compiler.sha(raw), original_options=registrations, checked_returns_per_image=len(CHECK_INPUTS),
                traced_inputs=TRACE_INPUTS, profiles=results)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2) + '\n')
