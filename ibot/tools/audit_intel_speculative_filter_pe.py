"""Compare shipped speculative extent filtering on an independently profiled numerical PE."""

import argparse
from collections import Counter
import gc
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from capstone import CS_ARCH_X86, CS_GRP_CALL, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM
import pefile
from unicorn import x86_const as x

from ibot.reference.application_presets import process_preset
from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.reference.pe_switch_profile import exception_function_extents
from .audit_intel_compiler_application_presets import policy_inputs
from .audit_intel_filtered_function_removal import FILTERED
from .audit_intel_function_boundary_reconciliation import RECONCILED
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_retained_unwind_intake import DONE
from .audit_intel_speculative_filter_catalog import INVOKE, LOADED_TEXT, RETURNED, TABLE_READY, WORKER
from .audit_intel_speculative_filter_matches import COMPARE
from .audit_intel_thunk_overlap import MARKED
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_compiler_intake import DISPATCH_START, FACTORY, ExceptionReaders, Handoff
from .audit_package_mono_image_writer import initialize_handler_cache
from .audit_package_mono_module_discovery import BASES, REFERENCE_SHA256, fingerprint, independent_decode
from .audit_package_mono_optimization_passes import ModuleCompiler
from .compiler_application_preset import apply_application_preset
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .nt_store_profile import FixtureText
from .pe_profile_dispatch import predict
from .pe_profile_intake import build
from .zlib_workload import BranchTrace


FIXTURES = Path(__file__).with_name('fixtures')
RUNNER = FIXTURES / 'check_speculative_extents.c'
INPUTS = (0, 1, -7, 0x4fffffff)
REPETITIONS = 16
CONSTANTS = dict(exact=3, short_one=5, short_ret=7, short_nop=11)
DEFAULT_PROCESS = r'C:\Games\ExtentLab.exe'
PRESETS = (
    ('FarCry6', 'FC_m64d3d12.dll', r'C:\Games\FarCry6.EXE', 0x89c00, (702,)),
    ('NarakaBladepoint', 'UnityPlayer.dll', r'C:\Games\NarakaBladepoint.exe', 0x8ac70, ()),
)
LENGTH_TEST = 0x1d0a80


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compile_fixture(directory, cc, filename):
    path = directory / filename
    subprocess.run([cc, '-shared', '-nostdlib', '-Wl,--entry,spec_driver,--image-base,0x140000000',
                    '-Wl,--no-insert-timestamp,--export-all-symbols,--strip-all',
                    FIXTURES/'speculative_filter_extents.S', '-o', path], check=True)
    raw = path.read_bytes()
    module = pefile.PE(data=raw)
    section, = (s for s in module.sections if s.IMAGE_SCN_MEM_EXECUTE)
    exports = {e.name.decode().removeprefix('spec_'): e.address for e in module.DIRECTORY_ENTRY_EXPORT.symbols}
    assert exports.keys() == {'driver', *CONSTANTS} and module.OPTIONAL_HEADER.AddressOfEntryPoint == exports['driver']
    return module, raw, section, exports


def _run_integer_fixture(directory, image, cases, fixture_base, flags):
    inputs = b''.join(struct.pack('<2I', entry, n & 0xffffffff) for entry, n in cases)
    with TemporaryDirectory(dir=directory, prefix='speculative-extents-') as temporary:
        scratch = Path(temporary)
        (scratch/'speculative-extents.bin').write_bytes(image)
        runner = scratch/'check-speculative-extents'
        placement = [] if fixture_base is None else ['-no-pie', f'-Wl,--section-start,.fixture_code={fixture_base:#x}']
        subprocess.run(['cc', '-O2', *flags, *placement, '-o', runner, RUNNER.with_suffix('.S'), RUNNER], cwd=scratch, check=True)
        return subprocess.run([runner], input=inputs, stdout=subprocess.PIPE, check=True).stdout


def integer_call_values(directory, image, cases, *, fixture_base=None):
    """Run the fixed numerical fixture without collecting instruction paths."""
    cases = tuple(cases)
    data = _run_integer_fixture(directory, image, cases, fixture_base, ['-DFIXTURE_VALUES_ONLY'])
    return struct.unpack(f'<{len(cases)}I', data)


def trace_integer_calls(directory, image, cases, *, fixture_base=None, load_registers=False):
    """Trace a fixture call, optionally recording R10 and RDX before each instruction."""
    cases = tuple(cases)
    flags = ['-DTRACE_LOAD_ADDRESSES'] if load_registers else []
    data = _run_integer_fixture(directory, image, cases, fixture_base, flags)
    cursor = 0
    results = []
    for entry, _ in cases:
        value, size = struct.unpack_from('<2I', data, cursor)
        path = struct.unpack_from(f'<{size}I', data, cursor + 8)
        assert path and path[0] == entry
        cursor += 8 + 4*size
        if load_registers:
            registers = tuple(struct.iter_unpack('<QQ', data[cursor:cursor+16*size]))
            assert len(registers) == size
            results.append((value, path, registers))
            cursor += 16*size
        else:
            results.append((value, path))
    assert cursor == len(data)
    return results


def _execute_fixture(directory, image, entries):
    cases = [(name, entry, value) for name, entry in sorted(entries.items()) for value in INPUTS]
    observed = trace_integer_calls(directory, image, [(entry, n) for _, entry, n in cases])
    paths, returns = [], {name: [] for name in sorted(entries)}
    for (name, _, n), (value, path) in zip(cases, observed, strict=True):
        expected = 4*n*n + 26 if name == 'driver' else n*n + CONSTANTS[name]
        assert value == expected & 0xffffffff, (name, n, value, expected)
        paths.append((name, path))
        returns[name].append(value)

    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    driver_calls = Counter()
    for name, path in paths:
        if name == 'driver':
            for pc, dest in zip(path, path[1:]):
                row = next(decoder.disasm(image[pc:pc+15], pc, count=1))
                if row.group(CS_GRP_CALL):
                    operand, = row.operands
                    assert operand.type == X86_OP_IMM and operand.imm == dest
                    driver_calls[pc, dest] += 1
    return paths, dict(arguments=INPUTS, entry_rvas=entries, returns=returns,
                       driver_calls=[(a, b, n) for (a, b), n in sorted(driver_calls.items())],
                       hardware_invocations=len(cases))


def measure_source(directory, module, raw, section, exports, *, filename):
    image = module.get_memory_mapped_image()
    paths, execution = _execute_fixture(directory, image, exports)
    trace = BranchTrace(0)
    text = FixtureText(0, image)
    start = section.VirtualAddress
    sizes = {row.address: row.size for row in trace.decode.disasm(image[start:start+section.Misc_VirtualSize], start)}
    for name, path in paths:
        if name == 'driver':
            for pc in path:
                trace.observe(text, pc, sizes[pc])
            trace.leave()
    branches = [(a, b, REPETITIONS*n, 0) for (a, b), n in sorted(trace.branches.items())]
    intervals = [(a, b, REPETITIONS*n) for (a, b), n in sorted(trace.intervals.items())]
    wire = write_file_hash_profile(filename, hashlib.sha512(raw).digest(), branches, intervals)
    return wire, dict(execution=execution, branch_rows=branches, interval_rows=intervals,
                      workload_repetitions=REPETITIONS, represented_driver_calls=len(INPUTS)*REPETITIONS,
                      profiled_instructions=REPETITIONS*trace.visits, profile_sha256=sha(wire))


class ExtentCompiler(ModuleCompiler):
    def __init__(self, image, module, raw, loaded, *, filename, process_path):
        self.preset_image = image
        self.process_path = process_path
        super().__init__(image, module, raw, loaded, filename=filename)

    def settings(self):
        super().settings()
        self.preset = apply_application_preset(self, self.preset_image, self.process_path)


def _boundary_filters(machine):
    # The source argument is a std::string owned by the main compiler harness.
    # Later handoff reuses this frame slot for output metadata.
    machine.put(FRAME + 0xe88, 'Q', machine.path)
    stages = {}
    labels = {FILTERED: 'after_frequency', RECONCILED: 'reconciled', INVOKE: 'after_unsafe', RETURNED: 'after_signature'}
    signature = dict(worker_entries=0, catalog=[], length_checks=[], comparisons=0)

    def snapshot(vm, pc, size, site):
        if site in labels:
            stages[labels[site]] = [[rva, machine.get(ptr + 8, 'Q')[0], machine.get(ptr + 0x9f, 'B')[0]]
                                    for rva, ptr in machine.functions().items()]
        elif site == WORKER:
            signature['worker_entries'] += 1
            assert vm.reg_read(x.UC_X86_REG_RDX) == machine.path
        elif site == TABLE_READY:
            frame = vm.reg_read(x.UC_X86_REG_RBP)
            lo, hi, capacity = machine.get(frame + 0x110, '3Q')
            assert lo <= hi <= capacity and (hi - lo) % 0x28 == 0
            signature['catalog'] = [machine.get(at, '2Q') for at in range(lo, hi, 0x28)]
        elif site == LENGTH_TEST:
            frame = vm.reg_read(x.UC_X86_REG_RBP)
            candidate, = machine.get(frame + 0xc8, 'Q')
            wanted, = machine.get(vm.reg_read(x.UC_X86_REG_R8) + 8, 'Q')
            signature['length_checks'].append((candidate-machine.loaded, vm.reg_read(x.UC_X86_REG_RAX), wanted))
        else:
            signature['comparisons'] += 1

    hooks = machine.watch((*labels, WORKER, TABLE_READY, LENGTH_TEST, COMPARE), snapshot)
    try:
        machine.run(FILTERED, MARKED)
    finally:
        for hook in hooks:
            machine.vm.hook_del(hook)
    return dict(stages=stages, signature=signature, retained=list(machine.functions()))


def initialize_compiler(vendor, module, raw, section, wire, decoded, loaded, *, filename, process_path):
    """Run native source discovery, preset-selected filters and lifting to the dispatcher."""
    machine = ExtentCompiler(vendor, module, raw, loaded, filename=filename, process_path=process_path)
    initialize_handler_cache(machine, vendor)
    relocations = machine.apply_image_relocations(module)
    start = section.VirtualAddress
    vector, root, outgoing, incoming, _ = machine.prepare_discovery(module, wire, start, start+section.Misc_VirtualSize)
    # The signature worker rebases each function against the first selected section.
    machine.put(FRAME + 0xae8, 'Q', vector)
    registers = machine.vm.context_save()
    machine.vm.reg_write(x.UC_X86_REG_RBP, FRAME)
    machine.run(0x1811bd, 0x1811d2)
    machine.vm.context_restore(registers)
    assert machine.get(machine.base + LOADED_TEXT, 'Q') == (loaded + start,)
    outgoing = {a-loaded: {b-loaded: pair for b, pair in group.items()} for a, group in outgoing.items()}
    windows, failures, scan = machine.scan(module, section, outgoing, {a-loaded for a in incoming}, decoded)
    _, workers = machine.decode(windows, failures)
    filters = machine.select(root)
    assert filters['tables_after_frequency'] == 0
    boundary = _boundary_filters(machine)
    retained = machine.functions()
    machine.handoff(vector, module)
    readers = ExceptionReaders(machine, vendor, module, dict(exception_function_extents(module, section)))
    machine.run(MARKED, DONE)
    unwind = readers.finish(retained)
    machine.run(DONE, FACTORY)
    capture = Handoff(machine, {'compiler': {'retained_table_jumps': [], 'tables_after_frequency': []}}, retained)
    machine.run(FACTORY, DISPATCH_START)
    handoff = capture.finish(module, section)
    return machine, dict(preset=machine.preset, relocations=relocations, scan=scan, workers=workers,
                         frequency=filters, boundary=boundary, unwind=unwind, handoff=handoff)


def _call_bindings(source, caller):
    bindings = []
    for block in source.functions[caller].blocks:
        for row in block.code:
            if row.opcode == 'CALL64pcrel32':
                kind, symbol = row.operands[0]
                assert kind == 5
                bindings.append((row.location, *source.targets[symbol]))
    return bindings


def _compare(directory, vendor, module, raw, section, wire, decoded, exports, loaded, tool, filename, process):
    policy = process_preset(process, *policy_inputs())
    enabled = bool(policy['settings']['DoSpecFilter'])
    source = build(module, section, decoded, wire, tool, loaded, speculative=enabled)
    machine, native = initialize_compiler(vendor, module, raw, section, wire, decoded, loaded,
                                          filename=filename, process_path=process)
    preset = native['preset']
    assert preset['settings_after'] == policy['settings'] and preset['callback_rva'] == policy['callback_rva']
    if enabled:
        assert filename in policy['settings']['TargetImageList']
    assert not preset['pass_gate_changes'] and not preset['pass_gate_writes']
    compare_entry(source, InlineGraph(machine, vendor), module, loaded)
    assert source.evidence['selected'] == fingerprint(native['boundary']['retained'])
    bindings = _call_bindings(source, exports['driver'])
    assert [(kind, rva) for _, kind, rva in bindings] == [
        ('function' if not enabled or name in ('exact', 'short_one') else 'source', exports[name])
        for name in ('exact', 'short_one', 'short_ret', 'short_nop')]

    predicted = predict(source, tool)
    blocks, forms, order, _, _ = predicted
    output_rva = machine.output - loaded
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output_rva)
    compiler = verify_native_prediction(machine, vendor, module, section, predicted, built, ranges)
    image = module.get_memory_mapped_image()
    assert len(image) <= output_rva
    entries = {name: output_rva + ranges[rva][0][0] for name, rva in exports.items() if rva in ranges}
    _, execution = _execute_fixture(directory, image.ljust(output_rva, b'\0') + built[-1], entries)
    omitted = set(exports.values()) - source.functions.keys()
    source_targets = {target for _, target, _ in execution['driver_calls'] if target < output_rva}
    assert source_targets == omitted
    return dict(source=source.evidence, native=native, call_bindings=bindings, ranges=ranges,
                output_rva=output_rva, linked_bytes=len(built[-1]), compiler=compiler, execution=execution), built[-1]


def _check_policy(control, enabled, exports, callback, expected_catalog):
    assert not control['native']['preset']['recognized'] and control['native']['preset']['callback_rva'] is None
    assert enabled['native']['preset']['callback_rva'] == callback
    before = control['native']['boundary']
    after = enabled['native']['boundary']
    start = before['stages']['after_frequency']
    assert start == after['stages']['after_frequency']
    assert start == [[rva, 61 if name == 'driver' else 9, 0] for name, rva in sorted(exports.items(), key=lambda x: x[1])]
    repaired = [[rva, 12 if rva == exports['short_ret'] else size, 0] for rva, size, _ in start]
    excluded = {exports['short_ret'], exports['short_nop']}
    assert before['stages']['reconciled'] == before['stages']['after_signature'] == repaired
    assert after['stages']['reconciled'] == [[rva, size, int(rva in excluded)] for rva, size, _ in repaired]
    assert after['stages']['after_unsafe'] == after['stages']['after_signature'] == [
        row for row in repaired if row[0] not in excluded]
    assert before['signature'] == dict(worker_entries=0, catalog=[], length_checks=[], comparisons=0)
    signature = after['signature']
    assert signature['worker_entries'] == 1 and signature['comparisons'] == 0
    assert tuple(size for _, size in signature['catalog']) == expected_catalog
    if expected_catalog:
        assert sorted(signature['length_checks']) == [(rva, size, expected_catalog[0])
                                                      for rva, size, _ in after['stages']['after_unsafe']]
    else:
        assert not signature['length_checks']
    assert control['compiler']['linked_sha256'] != enabled['compiler']['linked_sha256']


def audit(dll, cc):
    assert sha(dll.read_bytes()) == REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    cases = {}
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = build_encoder(directory)
        llvm = subprocess.check_output([tool, '--version'], text=True).strip()
        assert llvm == '19.1.7'
        for preset, filename, path, callback, catalog in PRESETS:
            module, raw, section, exports = compile_fixture(directory, cc, filename)
            decoded = independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
            wire, profile = measure_source(directory, module, raw, section, exports, filename=filename)
            controls = {}
            for label, process in (('default', DEFAULT_PROCESS), ('preset', path)):
                runs = []
                for loaded in BASES:
                    runs.append(_compare(directory, vendor, module, raw, section, wire, decoded, exports, loaded,
                                         tool, filename, process))
                    gc.collect()
                assert runs[0] == runs[1]
                controls[label] = runs[0][0]
            _check_policy(controls['default'], controls['preset'], exports, callback, catalog)
            cases[preset] = dict(filename=filename, pe_sha256=sha(raw), exports=exports, source_profile=profile,
                                 unwind_extents=exception_function_extents(module, section), controls=controls)
    return dict(dll_sha256=REFERENCE_SHA256, llvm_version=llvm, load_addresses=BASES, cases=cases,
                scope=['Each input is a compiled numerical fixture with the named module identity and a measured BTF0.',
                       'The native process lookup and callbacks supply the actual compiler setting values.',
                       'The original compiler discovers and filters the entire executable section before lifting.',
                       'The portable reconstruction and native compiler agree through linked bytes at both placements.',
                       'Native hardware traces check source and linked return values and direct call targets.'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
