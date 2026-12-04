"""Compare archived application presets on the initialized Intel compiler and portable policy."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

import pefile
from unicorn import x86_const as x

from ibot.reference.application_presets import process_preset
from ibot.reference.pass_dispatch import DEFAULT_SETTINGS
from .audit_intel_application_dispatch import IMPORT_NAMES
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_x86_native_decode import STACK, TLS
from .audit_package_mono_module_discovery import BASES, EVIDENCE
from .audit_package_mono_optimization_passes import ModuleCompiler
from .compiler_application_preset import CODEPAGE_UTF8, INITIALIZE, LOOKUP_CLEANED, PUBLISH, PUBLISHED, apply_application_preset
from .zlib_workload import MODULE, MODULE_SHA256


CATALOG = 'application-presets.json'
OVERRIDES = 'application-overrides.json'
ARCHIVED_PATHS = 'application-dispatch.json'
SELECTION = ('normalized_key', 'recognized', 'callback_rva')
REGISTERS = tuple(getattr(x, f'UC_X86_REG_{name}') for name in (
    'RAX', 'RCX', 'RDX', 'RBX', 'RSP', 'RBP', 'RSI', 'RDI', 'RIP', 'RFLAGS',
    *(f'R{i}' for i in range(8, 16)), *(f'XMM{i}' for i in range(16)),
))


def policy_inputs():
    applications = json.loads((EVIDENCE / CATALOG).read_bytes())['applications']
    overrides = json.loads((EVIDENCE / OVERRIDES).read_bytes())
    callbacks = {row['callback_rva']: row['assignments'] for row in overrides['comparison']['witnesses']}
    return applications, callbacks, overrides['constructor_values']


def caller_state(compiler, regions):
    vm = compiler.vm
    return (compiler.filename, tuple(vm.reg_read(reg) for reg in REGISTERS),
            tuple(bytes(vm.mem_read(address, size)) for address, size in regions))


def audit(dll, module_path):
    assert sha256(dll.read_bytes()).hexdigest() == REFERENCE_SHA256
    raw = module_path.read_bytes()
    assert sha256(raw).hexdigest() == MODULE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    compiler = ModuleCompiler(image, pefile.PE(data=raw, fast_load=True), raw, BASES[1], filename=MODULE)
    imports = tuple((entry.address, 8) for lib in image.DIRECTORY_ENTRY_IMPORT for entry in lib.imports
                    if entry.name and entry.name.decode() in IMPORT_NAMES)
    regions = ((STACK, 0x12000), (TLS + 8, 16), (compiler.path, 32), *imports)
    archived = json.loads((EVIDENCE / ARCHIVED_PATHS).read_bytes())
    applications, callbacks, defaults = policy_inputs()
    counts, callback_results, neutral = Counter(), {}, []
    snapshot_digest = sha256()
    for case in archived['cases']:
        path = case['path']
        compiler.settings()
        outer = caller_state(compiler, regions)
        native = apply_application_preset(compiler, image, path)
        assert caller_state(compiler, regions) == outer, path
        portable = process_preset(path, applications, callbacks, defaults)
        assert all(native[key] == portable[key] == case[key] for key in SELECTION), path
        assert native['settings_before'] == defaults and native['settings_after'] == portable['settings'], path
        assert native['module_filename'] == MODULE and native['option_count'] == 103 and native['published'], path
        assert native['pass_gates_before'] == native['pass_gates_after'] == DEFAULT_SETTINGS, path
        assert not native['pass_gate_changes'] and not native['pass_gate_writes'], path
        snapshot_digest.update(json.dumps(native, sort_keys=True, separators=(',', ':')).encode('utf-8') + b'\n')

        callback = native['callback_rva']
        if callback:
            counts['callback'] += 1
            changes = native['settings_changes']
            assert sorted(callbacks[callback]) == case['assigned_settings']
            assert callback_results.setdefault(callback, changes) == changes
        elif native['recognized']:
            counts['known_without_callback'] += 1
        else:
            counts['unknown'] += 1
            neutral.append(dict(path=path, normalized_key=native['normalized_key']))

    assert counts == archived['lookup_results'] and callback_results.keys() == callbacks.keys()
    assert len(applications) == 57 and sum(counts.values()) == 120 and len(DEFAULT_SETTINGS) == 20
    return dict(sha256=REFERENCE_SHA256, module=MODULE, module_sha256=MODULE_SHA256, loaded=compiler.loaded,
                initializers=compiler.startup['initializers']['count'], option_count=103,
                source_data=[CATALOG, OVERRIDES, ARCHIVED_PATHS],
                lookup_and_cleanup_rvas=(INITIALIZE, LOOKUP_CLEANED), publisher_rvas=(PUBLISH, PUBLISHED),
                supplied_path_codepage=CODEPAGE_UTF8, pathname_imports=IMPORT_NAMES,
                applications=len(applications), paths=sum(counts.values()), lookup_results=dict(counts),
                startup_policy_settings=defaults, startup_pass_gate_values=dict(DEFAULT_SETTINGS),
                native_pass_gate_writes=0, pass_gate_changes=0, preserved_caller_states=sum(counts.values()),
                native_snapshot_sha256=snapshot_digest.hexdigest(), neutral=neutral,
                callback_changes=[dict(callback_rva=rva, settings_changes=callback_results[rva])
                                  for rva in sorted(callback_results)],
                scope='The supplied main process path selects the preset. The initialized compiler already holds '
                      'its separate zlib source-module identity and options pointer. The native lookup and cleanup '
                      'join to the native publisher on that constructed options object.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--module', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    library = args.module or args.dll.resolve().parent.parent / MODULE_SHA256[:16] / MODULE
    args.out.write_text(json.dumps(audit(args.dll, library), indent=2) + '\n')
