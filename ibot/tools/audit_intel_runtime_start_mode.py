"""Verify the stock HITMAN3 runtime mode and its effect on a measured numerical executable."""

import argparse
import gc
import json
import os
from ntpath import basename
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as x

from ibot.reference.application_presets import process_preset
from ibot.reference.application_profiles import profile_module_names
from . import audit_intel_register_tail as tails
from . import audit_intel_zlib_compilation as compiler
from .audit_intel_compiler_application_presets import policy_inputs
from .audit_intel_pass_dispatch import observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_preset_incomplete_pe import PATHS, compile_case
from .llvm19_mc import build_encoder


SELECT, SLOT = 0x1F7F99, 0x268
MODES = {0x1F7FB1: 'parallel', 0x1F8070: 'serial'}
APPLICATIONS = (PATHS[0], r'C:\Games\HiTmAn3.ExE')


def mode_evidence(dll, vendor):
    rows, ranges = observe_instruction_ranges(dll, vendor, {
        'read_startup_mode': (SELECT, 0x1F7FB1),
        'parallel_log_label': (0x1F7FCF, 0x1F7FD6),
        'serial_log_label': (0x1F808E, 0x1F8095),
        'parallel_worker_creation': (0x1F8029, 0x1F802F),
        'worker_calls_initializer': (0x10E7CF, 0x10E7D4),
        'serial_callback_calls_initializer': (0x10E917, 0x10E91C),
    })
    assert rip_target(rows[SELECT], 1) == OPTIONS_GLOBAL
    assert rows[0x1F7FA0].operands[1].mem.disp == SLOT
    assert rows[0x1F7FA7].mnemonic == 'cmp' and rows[0x1F7FA7].operands[0].size == 4
    assert rows[0x1F7FAB].mnemonic == 'je' and rows[0x1F7FAB].operands[0].imm == 0x1F8070
    for label, site in (('parallel', 0x1F7FCF), ('serial', 0x1F808E)):
        assert vendor.get_string_at_rva(rip_target(rows[site], 1)).decode('ascii') == f'IbtInit: RuntimeEngine {label} mode start.'
    imports = {entry.address - vendor.OPTIONAL_HEADER.ImageBase: entry.name
               for library in vendor.DIRECTORY_ENTRY_IMPORT for entry in library.imports}
    assert rows[0x1F8029].mnemonic == 'call' and imports[rip_target(rows[0x1F8029], 0)] == b'CreateThread'
    for site in (0x10E7CF, 0x10E917):
        assert rows[site].mnemonic == 'call' and rows[site].operands[0].imm == 0x109C10
    return ranges


def read_mode(machine):
    saved = machine.vm.context_save()
    try:
        options, = machine.get(machine.base + OPTIONS_GLOBAL, 'Q')
        setting, = machine.get(options + SLOT, 'Q')
        value, = machine.get(setting + 0x30, 'I')
        machine.vm.emu_start(machine.base + SELECT, 0, count=4)
        choice = MODES[machine.vm.reg_read(x.UC_X86_REG_RIP) - machine.base]
        assert choice == ('parallel' if value else 'serial')
        return value, choice
    finally:
        machine.vm.context_restore(saved)


def audit(dll, cc):
    assert compiler.sha(dll.read_bytes()) == compiler.REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    ranges = mode_evidence(dll, image)
    catalog = policy_inputs()
    stock = [row['name'] for row in catalog[0] if 'ParallelRun' in catalog[1].get(row['callback_rva'], {})]
    assert stock == ['HITMAN3']
    shape = dict(guarded=True, framed=False, call_adjust=False, profile_indirect=True)
    policies, outputs, reports = [], [], []
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        module, raw, text, exports = tails.compile_fixture(directory, cc, executable=True, **shape)
        assert not module.is_dll()
        decoded = compiler.independent_decode(module.get_data(text.VirtualAddress, text.Misc_VirtualSize), text.VirtualAddress)
        inputs = tails.workload(cold=False, **shape)
        tool = build_encoder(directory)
        for path in APPLICATIONS:
            policy = process_preset(path, *catalog)
            policies.append(policy['settings'])
            filename = basename(path)
            settings = policy['settings']
            assert profile_module_names(filename, settings['TargetImageList'], exclude_executable=bool(settings['ExcludeExe']),
                                        pci_subkeys=()) == (filename,)
            wire, _, profile = tails.measure_profile(raw, module, exports, inputs, filename=filename)
            results = []
            for base in compiler.BASES:
                modes = []
                source, out, linked, placed, record = compile_case(
                    image, module, raw, text, decoded, wire, base, filename, path, policy, tool,
                    observe_settings=lambda machine: modes.append(read_mode(machine)),
                )
                assert not record['preset']['pass_gate_changes'] and not record['preset']['pass_gate_writes']
                assert len(modes) == 1 and modes[0][0] == settings['ParallelRun']
                entry = out + placed[exports['driver']][0][0]
                execution = tails.execute(raw, base, entry, inputs, linked=linked, output=out)
                assert execution['returns_sha256'] == profile['measured']['returns_sha256']
                results.append(dict(mode=modes[0][1], setting=modes[0][0], retained=sorted(source.functions),
                                    function_order=record['function_order'], ranges=placed, passes=record['passes'],
                                    linked_bytes=len(linked), linked_sha256=compiler.sha(linked), execution=execution))
                outputs.append(linked)
                gc.collect()
            assert results[0] == results[1]
            reports.append(dict(process_path=path, callback=policy['callback_rva'], profile_sha256=compiler.sha(wire),
                                branch_rows=profile['branches'], range_rows=profile['ranges'], **results[0]))
    left, right = reports
    assert left['mode'] == 'parallel' and right['mode'] == 'serial'
    assert set(k for k in policies[0] if policies[0][k] != policies[1][k]) == {'ParallelRun'}
    assert len(outputs) == 4 and all(blob == outputs[0] for blob in outputs)
    for key in ('branch_rows', 'range_rows', 'retained', 'function_order', 'ranges', 'passes', 'execution'):
        assert left[key] == right[key]
    return dict(dll_sha256=compiler.REFERENCE_SHA256, executable_sha256=compiler.sha(raw), load_addresses=compiler.BASES,
                mode_evidence=ranges, stock_overrides=stock, cases=reports,
                scope='The original mode selection reads the same constructed options used for compilation. The test '
                      'stops at its selected startup branch and separately executes the measured compiler workload.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2) + '\n')
