"""Compare a selected application preset from lifted-function admission to linked execution."""

import argparse
import gc
import json
from ntpath import basename
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as x

from ibot.reference.application_presets import process_preset
from ibot.reference.application_profiles import profile_module_names
from . import audit_intel_register_tail as tails
from . import audit_intel_zlib_compilation as z
from .audit_intel_compiler_application_presets import policy_inputs
from .audit_intel_incomplete_function_filter import DONE, ENTRY
from .audit_intel_zlib_inlining import InlineGraph, prime
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_compiler_intake import binary_functions, block_vector
from .compiler_application_preset import apply_application_preset
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build
from .zlib_workload import execute_translated_exports


PATHS = (r'C:\Performance Lab\ResearchHost.exe', r'D:/Performance Lab/rELIcCoH3.ExE')
SETTING = 'DoFilterIncompleteFunc'


class PresetCompiler(z.writer.ModuleCompiler):
    def __init__(self, image, module, raw, base, filename, process_path):
        self.vendor, self.process_path = image, process_path
        super().__init__(image, module, raw, base, filename=filename)

    def settings(self):
        super().settings()
        self.preset = apply_application_preset(self, self.vendor, self.process_path)


def observe_filter(machine):
    before, blocks, visits, queued, removed = [], {}, [], {}, []

    def observe(vm, pc, size, site):
        if site == ENTRY:
            frame = vm.reg_read(x.UC_X86_REG_RBP)
            engine, = machine.get(frame + 0x1d0, 'Q')
            context, = machine.get(engine + 0x220, 'Q')
            functions = binary_functions(machine, context)
            before.extend(functions)
            for rva, fn in functions.items():
                for block in block_vector(machine, fn + 0x3e0):
                    offset, = machine.get(block + 0x80, 'I')
                    blocks[block] = rva, offset
        elif site == 0x1675a6:
            visits.append(blocks[vm.reg_read(x.UC_X86_REG_RCX)])
        elif site == 0x167684:
            value, = machine.get(vm.reg_read(x.UC_X86_REG_R8), 'Q')
            rva, offset = visits[-1]
            assert value == machine.loaded + rva and rva not in queued
            queued[rva] = rva + offset
        elif site == DONE:
            frame = vm.reg_read(x.UC_X86_REG_RBP)
            assert machine.get(frame + 0x148, 'Q') == (len(queued),)
        else:
            rva = vm.reg_read(x.UC_X86_REG_RSI) - machine.loaded
            assert rva in queued and vm.reg_read(x.UC_X86_REG_RAX)
            removed.append(rva)

    machine.watch((ENTRY, 0x1675a6, 0x167684, DONE, 0x16864c), observe)
    return before, visits, queued, removed


def compile_case(image, module, raw, section, decoded, wire, base, filename, process_path, policy, tool, *,
                 observe_settings=None):
    enabled = bool(policy['settings'][SETTING])
    source = build(module, section, decoded, wire, tool, base, filter_incomplete=enabled)
    predicted = predict(source, tool)
    blocks, forms, order, _, _ = predicted
    output = (module.OPTIONAL_HEADER.SizeOfImage + 0xffff) & -0x10000
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, base, output)

    discovery = z.replay(image, module, section, wire, decoded, base, filename=filename)
    machine = PresetCompiler(image, module, raw, base, filename, process_path)
    z.writer.initialize_handler_cache(machine, image)
    before, visits, queued, removed = observe_filter(machine)
    native = z.writer.replay_compiler(machine, image, module, section, wire, decoded, discovery, base)
    preset = machine.preset
    if observe_settings is not None:
        observe_settings(machine)
    assert all(preset[key] == policy[key] for key in ('normalized_key', 'recognized', 'callback_rva'))
    assert preset['settings_before'][SETTING] == 0 and preset['settings_after'] == policy['settings']
    assert not preset['pass_gate_changes'] and not preset['pass_gate_writes']
    assert before and set(before) - set(removed) == source.functions.keys()
    assert sorted(queued) == removed == native['compiler']['omitted_source_rvas']
    if enabled:
        assert visits and source.evidence['incomplete_filter']['removed'] == queued
    else:
        assert not visits and not removed
    compare_entry(source, InlineGraph(machine, image), module, base)
    result = verify_native_prediction(machine, image, module, section, predicted, built, ranges)
    record = dict(preset=preset, visited_blocks=len(visits), before=before, queued_leaves=sorted(queued.items()),
                  retained=sorted(source.functions), inliner_clones=result['decisions']['inlined_sites'],
                  passes=len(result['stages']) - 1, function_order=result['function_order'],
                  ranges=ranges, linked_bytes=len(built[-1]), linked_sha256=result['linked_sha256'])
    return source, output, built[-1], ranges, record


class EntryVisits:
    def __init__(self, base, original):
        self.pc = base + original
        self.count = 0

    def observe(self, vm, pc, size):
        self.count += pc == self.pc

    def leave(self):
        pass


def callback_image(directory, cc, image, tool, catalog):
    options = dict(guarded=True, framed=False, call_adjust=False, profile_indirect=True)
    module, raw, text, exports = tails.compile_fixture(directory, cc, executable=True, **options)
    assert not module.is_dll()
    decoded = z.independent_decode(module.get_data(text.VirtualAddress, text.Misc_VirtualSize), text.VirtualAddress)
    inputs = tails.workload(cold=False, **options)
    cases, profiles = {}, {}
    source_trace = None
    target = exports['dispatch']
    for path in PATHS:
        policy = process_preset(path, *catalog)
        filename = basename(path)
        settings = policy['settings']
        proposed = profile_module_names(filename, settings['TargetImageList'],
                                        exclude_executable=bool(settings['ExcludeExe']), pci_subkeys=())
        assert proposed == (filename,)
        wire, _, measured = tails.measure_profile(raw, module, exports, inputs, filename=filename)
        if source_trace is None:
            source_trace = measured
        assert measured == source_trace
        profiles[path] = dict(module=filename, proposed=proposed, profile_sha256=z.sha(wire))
        runs = []
        for base in z.BASES:
            source, out, linked, ranges, run = compile_case(image, module, raw, text, decoded, wire, base,
                                                            filename, path, policy, tool)
            enabled = bool(policy['settings'][SETTING])
            calls = [row for block in source.functions[exports['invoke']].blocks for row in block.code
                     if row.opcode == 'CALL64r']
            call, = calls
            profile = tails.normalized_targets(source, call, base)
            references = [(row.location, row.opcode, source.targets[symbol][0])
                          for block in source.functions[exports['driver']].blocks for row in block.code
                          for kind, symbol in prime(row) if kind == 5 and symbol in source.targets
                          and source.targets[symbol][1] == target]
            binding = 'source' if enabled else 'function'
            assert [v[1:] for v in references] == [('CALL64pcrel32', binding), ('LEA64r', binding)]
            assert profile == [(target, binding, 72, 0), (exports['complete'], 'function', 24, 0)]
            visits = EntryVisits(base, target)
            execution = tails.execute(raw, base, out + ranges[exports['driver']][0][0], inputs, linked=linked,
                                      output=out, trace=visits)
            assert execution['returns_sha256'] == measured['measured']['returns_sha256']
            assert visits.count == (168 if enabled else 72)
            if enabled:
                assert run['queued_leaves'] == [(target, target + 7)]
            run.update(references=references, indirect_profile=profile, original_dispatch_visits=visits.count,
                       execution=execution)
            runs.append(run)
            gc.collect()
        assert runs[0] == runs[1]
        cases[path] = runs[0]
    return dict(module_sha256=z.sha(raw), measured_source=source_trace, profiles=profiles, exports=exports, cases=cases)


def zlib_image(dll, module_path, tool, catalog):
    image, module, raw, section, decoded = z.program_inputs(dll, module_path)
    wire = z.verified_workload_profile(raw)
    baseline = json.loads((z.EVIDENCE / 'zlib-pe-dispatch-image.json').read_bytes())['result']
    runs = []
    path = PATHS[1]
    policy = process_preset(path, *catalog)
    for base in z.BASES:
        _, out, linked, ranges, run = compile_case(image, module, raw, section, decoded, wire, base, z.MODULE,
                                                   path, policy, tool)
        run['execution'] = execute_translated_exports(raw, base, linked, out, ranges)
        assert run['execution'] == baseline['execution'] and run['linked_sha256'] == baseline['linked_sha256']
        assert run['visited_blocks'] == 1632 and run['queued_leaves'] == []
        runs.append(run)
        gc.collect()
    assert runs[0] == runs[1]
    return dict(module_sha256=z.MODULE_SHA256, profile_sha256=z.sha(wire), result=runs[0])


def audit(dll, cc, module_path):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    catalog = policy_inputs()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        tool = build_encoder(directory)
        callbacks = callback_image(directory, cc, image, tool, catalog)
        library = zlib_image(dll, module_path, tool, catalog)
    return dict(dll_sha256=z.REFERENCE_SHA256, load_addresses=z.BASES,
                callback_image=callbacks, zlib=library,
                scope='The same numerical main executable is submitted under two names with identical branch observations. '
                      'The zlib control submits an independent DLL directly to the initialized compiler.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    args.out.write_text(json.dumps(audit(args.dll, args.cc, library), indent=2) + '\n')
