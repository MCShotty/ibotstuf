"""Verify the executable and per-module frequency settings on a profiled numerical PE."""

import argparse
import gc
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as x

from ibot.reference.function_frequency import DEFAULT_EXE_FREQUENCY, exe_frequency_threshold
from ibot.reference.pe_switch_profile import exception_function_extents
from ibot.reference.profile_records import profile_vectors
from .audit_intel_filtered_function_removal import FILTERED
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_register_tail import (
    NAME, callback_result, compile_fixture, execute, measure_profile, normalized_targets, workload,
)
from .audit_intel_retained_unwind_intake import DONE
from .audit_intel_thunk_overlap import MARKED
from .audit_intel_zlib_compilation import sha
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_compiler_intake import DISPATCH_START, FACTORY, ExceptionReaders, Handoff
from .audit_package_mono_image_writer import initialize_handler_cache
from .audit_package_mono_module_discovery import BASES, REFERENCE_SHA256, independent_decode, table_sections
from .audit_package_mono_optimization_passes import ModuleCompiler
from .audit_package_translation_handoff import TranslationHandoffProbe
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build
from .zlib_workload import BranchTrace


EXE_OPTION, MODULE_FIELD, CUTOFF_LOADED = 0x1d0, 0x2bc, 0x1831af
NAMES = ('absent.dll', NAME.swapcase())
TRIALS = (19, (1, 4096)), (DEFAULT_EXE_FREQUENCY, (1,)), (76, (1,)), (0x80000000, (1,))


class FrequencyCompiler(ModuleCompiler):
    def __init__(self, image, module, raw, loaded, exe_frequency, module_frequency):
        super().__init__(image, module, raw, loaded, filename=NAME)
        self.vendor = image
        self.exe_frequency, self.module_frequency = exe_frequency, module_frequency

    def settings(self):
        super().settings()
        options, = self.get(self.base + OPTIONS_GLOBAL, 'Q')
        option, = self.get(options + EXE_OPTION, 'Q')
        self.put(option + 0x30, 'I', self.exe_frequency)

    def finish_section(self, profile):
        super().finish_section(profile, module_frequency=self.module_frequency)


def published_frequency(probe, text, wire, loaded, exe_frequency, module_frequency):
    root, = struct.unpack_from('<I', wire)
    branches, ranges = profile_vectors(wire, root)
    probe.attach(branches, ranges, (loaded,), 0, loaded + text.VirtualAddress, text.Misc_VirtualSize)
    inner = probe.connect(NAMES, (37, module_frequency), NAME, exe_frequency, module_frequency)
    return probe.get(inner + MODULE_FIELD, 'I')[0]


def native_selection(machine, module, text, wire, decoded, source, expected_hottest):
    machine.apply_image_relocations(module)
    start = text.VirtualAddress
    vector, profile, outgoing, incoming, _ = machine.prepare_discovery(module, wire, start, start + text.Misc_VirtualSize)
    loaded = machine.loaded
    outgoing = {a-loaded: {b-loaded: row for b, row in group.items()} for a, group in outgoing.items()}
    windows, failures, scan = machine.scan(module, text, outgoing, {a-loaded for a in incoming}, decoded)
    substitutions, workers = machine.decode(windows, failures)
    cutoffs, published, hottest = set(), set(), {}

    def observe(vm, pc, size, site):
        cutoffs.add(vm.reg_read(x.UC_X86_REG_RDX))
        published.add(machine.get(FRAME + MODULE_FIELD, 'I')[0])

    hook, = machine.watch((CUTOFF_LOADED,), observe)
    try:
        filters = machine.select(profile, observe_frequency=hottest.update)
    finally:
        machine.vm.hook_del(hook)
    assert cutoffs == {exe_frequency_threshold(machine.exe_frequency)} and published == {machine.module_frequency}
    assert hottest == expected_hottest
    assert source.evidence['candidates'] == scan['candidates'] and source.evidence['admitted'] == workers['admitted']
    assert source.evidence['selected'] == filters['frequency_retained']
    assert list(source.functions) == list(machine.functions())
    if not source.functions:
        return None

    registers = machine.vm.context_save()
    try:
        tables = table_sections(machine, vector, module, substitutions, outgoing)
    finally:
        machine.vm.context_restore(registers)
    assert filters['tables_after_frequency'] == len(tables)
    machine.run(FILTERED, MARKED)
    retained = machine.functions()
    assert retained.keys() == source.functions.keys()
    table_jumps = [row['jump'] for row in tables if row['owner'] in retained]
    assert table_jumps == source.discovery['retained_table_jumps']
    machine.handoff(vector, module)
    readers = ExceptionReaders(machine, machine.vendor, module, dict(exception_function_extents(module, text)))
    machine.run(MARKED, DONE)
    readers.finish(retained)
    machine.run(DONE, FACTORY)
    handoff = Handoff(machine, {'compiler': dict(tables_after_frequency=tables, retained_table_jumps=table_jumps)}, retained)
    machine.run(FACTORY, DISPATCH_START)
    handoff.finish(module, text)
    return retained


def check_retained_callbacks(raw, loaded, exports, ranges, linked, output):
    results = {}
    for choose, name in enumerate(('low', 'high')):
        rva = exports[name]
        if rva not in ranges:
            continue
        values = (0, 1, -7, 0x4fffffff)
        inputs = [(value & 0xffffffff, 0, callback_result(choose, value) & 0xffffffff) for value in values]
        entry = output + ranges[rva][0][0]
        original = execute(raw, loaded, rva, inputs)
        translated = execute(raw, loaded, entry, inputs, linked=linked, output=output)
        assert original['checked_returns'] == translated['checked_returns'] == len(values)
        assert original['returns_sha256'] == translated['returns_sha256']
        assert set(translated['instructions']) == {'linked'}
        results[name] = dict(entry_rva=entry, arguments=values, checked_returns=len(values),
                             returns_sha256=translated['returns_sha256'])
    return results


def compare_case(image, module, raw, text, exports, wire, decoded, inputs, tool, loaded, exe_frequency,
                 module_frequency, expected_hottest):
    source = build(module, text, decoded, wire, tool, loaded, exe_frequency=exe_frequency)
    machine = FrequencyCompiler(image, module, raw, loaded, exe_frequency, module_frequency)
    initialize_handler_cache(machine, image)
    retained = native_selection(machine, module, text, wire, decoded, source, expected_hottest)
    cutoff = exe_frequency_threshold(exe_frequency)
    selected = [rva for rva, count in sorted(expected_hottest.items()) if count > cutoff]
    assert selected == list(source.functions)
    result = dict(unsigned_cutoff=cutoff, retained=selected,
                  at_cutoff=sorted(rva for rva, count in expected_hottest.items() if count == cutoff))
    if retained is None:
        return result

    compare_entry(source, InlineGraph(machine, image), module, loaded)
    dispatch = source.functions[exports['dispatch']]
    transfer, = (block.code[-1] for block in dispatch.blocks if block.dynamic_branch)
    decision = normalized_targets(source, transfer, loaded)
    targets = (exports['low'], exports['high'])
    assert decision == [(rva, 'function' if rva in selected else 'source', expected_hottest[rva], 0) for rva in targets]

    predicted = predict(source, tool)
    blocks, forms, order, _, _ = predicted
    output = (module.OPTIONAL_HEADER.SizeOfImage + 0xffff) & -0x10000
    assert machine.output == loaded + output
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output)
    compiler = verify_native_prediction(machine, image, module, text, predicted, built, ranges)
    assert set(ranges) == set(retained)
    trace = BranchTrace(loaded)
    linked = built[-1]
    linked_entry = output + ranges[exports['driver']][0][0]
    execution = execute(raw, loaded, linked_entry, inputs, trace=trace, linked=linked, output=output)
    source_callbacks = [(pc, dst, n) for (pc, dst), n in sorted(trace.branches.items()) if pc >= output and dst in targets]
    for target in set(targets) - set(selected):
        assert sum(n for _, dst, n in source_callbacks if dst == target) == expected_hottest[target]
    direct = check_retained_callbacks(raw, loaded, exports, ranges, linked, output)
    return dict(result, target_profile=decision, compiler=compiler, ranges=ranges, output_rva=output,
                linked_bytes=len(linked), execution=execution, direct_callback_execution=direct,
                linked_transfers_to_source_callbacks=source_callbacks)


def audit(dll, cc, encoder=None):
    assert sha(dll.read_bytes()) == REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = encoder or build_encoder(directory)
        llvm = subprocess.check_output([tool, '--version'], text=True).strip()
        assert llvm == '19.1.7'
        shape = dict(guarded=False, framed=False, call_adjust=False)
        module, raw, text, exports = compile_fixture(directory, cc, **shape)
        decoded = independent_decode(module.get_data(text.VirtualAddress, text.Misc_VirtualSize), text.VirtualAddress)
        inputs = workload(cold=False, **shape)
        wire, trace, profile = measure_profile(raw, module, exports, inputs)
        cases, original = [], []
        for loaded in BASES:
            observed = BranchTrace(loaded)
            original.append(execute(raw, loaded, exports['driver'], inputs, trace=observed))
            assert (observed.branches, observed.intervals) == (trace.branches, trace.intervals)
        assert all(run == profile['measured'] for run in original)
        expected = {exports[name]: count for name, count in dict(driver=96, dispatch=96, switch=96, low=20, high=76).items()}
        assert all(sum(n for (_, dst), n in trace.branches.items() if dst == rva) == count
                   for rva, count in expected.items() if rva != exports['driver'])
        probe = TranslationHandoffProbe(image)
        for exe_frequency, module_fields in TRIALS:
            runs = []
            for loaded in BASES:
                for configured in module_fields:
                    published = published_frequency(probe, text, wire, loaded, exe_frequency, configured)
                    assert published == configured
                    result = compare_case(image, module, raw, text, exports, wire, decoded, inputs, tool, loaded,
                                          exe_frequency, published, expected)
                    runs.append(result)
                    if 'execution' in result:
                        assert result['execution']['returns_sha256'] == profile['measured']['returns_sha256']
                    gc.collect()
            assert all(result == runs[0] for result in runs)
            cases.append(dict(exe_frequency=exe_frequency, published_module_fields=module_fields, **runs[0]))
        assert [len(case['retained']) for case in cases] == [5, 4, 3, 0]
        assert len({case['compiler']['linked_sha256'] for case in cases if 'compiler' in case}) == 3
    return dict(dll_sha256=REFERENCE_SHA256, source_sha256=sha(raw), profile_sha256=sha(wire), llvm_version=llvm,
                load_addresses=BASES, module=NAME, option_module_names=NAMES, exports=exports, hottest_counts=expected,
                source_execution=profile['measured'], cases=cases,
                scope=dict(module_field='Original name lookup and Translator field publication on the same measured profile. '
                                        'The initialized compiler receives the observed DWORD in its harness handoff.',
                           exe_field='Configured DWORD on the original constructed options object.',
                           execution='Windows x64 calls in the two emulated private image placements.',
                           empty='Compared through decoded-function frequency removal.'))


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--encoder', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc, args.encoder), indent=2) + '\n')
