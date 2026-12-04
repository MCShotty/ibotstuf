"""Measure which functions Intel lifts from its shipped Mono profile after compiler startup."""

import argparse
import json
from pathlib import Path

from unicorn import x86_const as x

from ibot.reference.pe_switch_profile import exception_function_extents
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_pass_dispatch import observe_instruction_ranges, rip_target
from .audit_intel_profile_jump_table_counts import JUMP_TABLES
from .audit_package_mono_compiler_intake import (
    DISPATCH_START, DONE, FACTORY, FILTERED, MARKED, ExceptionReaders, binary_functions, instruction_shape,
    measure, replay_compiler,
)
from .audit_package_mono_module_discovery import BASES, EVIDENCE, MODULE, MODULE_HASH, REFERENCE_SHA256, TRACE
from .intel_compiler_startup import CRT_BEGIN, CRT_END, InitializedCompiler


def placed(image, module, raw, section, profile, decoded, previous, loaded):
    p = InitializedCompiler(image, module, raw, loaded)
    measurement = replay_compiler(p, image, module, section, profile, decoded, previous, loaded)
    result = dict(startup=p.startup, expanded_profile=p.profile_at_handoff,
                  jump_tables_after_lifting=p.get(p.base+JUMP_TABLES, 'B')[0], **measurement)
    result['switch_control'] = [focused(image, module, raw, section, profile, loaded, value) for value in (0, 1)]
    return result


def focused(image, module, raw, section, profile, loaded, table_mode):
    switch = json.loads((EVIDENCE/'package-profiled-mono-image.json').read_bytes())['switches'][0]
    p = InitializedCompiler(image, module, raw, loaded)
    assert p.get(p.base+JUMP_TABLES, 'B') == (1,)
    p.put(p.base+JUMP_TABLES, 'B', table_mode)
    p.apply_image_relocations(module)
    vector, _, _ = p.function(module, profile, switch)
    p.run(FILTERED, MARKED)
    retained = p.functions()
    owner = switch['owner'][0]
    assert list(retained) == [owner]
    p.handoff(vector, module)
    readers = ExceptionReaders(p, image, module, dict(exception_function_extents(module, section)))
    p.run(MARKED, DONE)
    readers.finish(retained)
    p.run(DONE, FACTORY)
    queued = []

    def queue(vm, pc, size, site):
        assert p.get(vm.reg_read(x.UC_X86_REG_R8), 'Q') == (loaded+owner,)
        queued.append(site)

    hooks = p.watch((0x166025, 0x166550, 0x166e5d, 0x166ece, 0x166feb, 0x1674fe, 0x167684), queue)
    p.run(FACTORY, 0x18abba)
    for hook in hooks:
        p.vm.hook_del(hook)
    context, = p.get(FRAME+0x820, 'Q')
    functions = binary_functions(p, context)
    assert functions.keys() == p.functions().keys()
    result = dict(owner=owner, jump=switch['site'], initial_table_mode=table_mode,
                  bound_table_mode=p.get(p.base+JUMP_TABLES, 'B')[0], rejection_sites=queued,
                  lifted=instruction_shape(p, functions), passes=[])
    if not table_mode:
        assert not functions and queued == [0x166025, 0x166550, 0x166ece]
        return result
    assert list(functions) == [owner] and not queued
    sites = json.loads((EVIDENCE/'pass-dispatch.json').read_bytes())['pass_sites']
    names = {pc: row['rtti'][4:].split('@')[0] for row in sites for pc in row['invocation_rvas']}

    def before_pass(vm, pc, size, site):
        result['passes'].append(dict(pass_name=names[site], entry=instruction_shape(p, binary_functions(p, context))))

    hooks = p.watch(names, before_pass)
    p.run(0x18abba, DISPATCH_START)
    p.run(DISPATCH_START, 0x18ac01)
    for hook in hooks:
        p.vm.hook_del(hook)
    assert len(result['passes']) == 13
    result['returned'] = instruction_shape(p, binary_functions(p, context))
    return result


def compare(dll, image, prior, runs):
    assert len(runs) == 2 and runs[0] == runs[1]
    run = runs[0]
    cold = json.loads((EVIDENCE/'package-mono-compiler-intake.json').read_bytes())['result']
    hot = run['compiler']
    assert run['unwind'] == cold['unwind']
    for field in ('source_section', 'table_jumps', 'named_import_slots', 'ordinal_import_slots'):
        assert hot[field] == cold['compiler'][field]
    assert hot['stages'][:3] == cold['compiler']['stages'][:3]
    expected = prior['result']['compiler']['boundary_retained']
    assert all(s['compiler_functions'] == s['source_functions'] == expected for s in hot['stages'][3:])
    assert not hot['omitted_source_rvas']
    assert hot['table_jumps_with_owner_at_dispatch'] == prior['result']['compiler']['retained_table_jumps']
    assert run['jump_tables_after_lifting'] == 2
    code, spans = observe_instruction_ranges(dll, image, {
        'runtime_calls_initializer_table': (0x16ecb13, 0x16ecb26),
        'jump_table_initializer': (0x208f0d, 0x208f5e),
        'transition_to_moveable_tables': (0x2a4206, 0x2a4226),
    })
    assert {rip_target(code[k], 1) for k in (0x16ecb13, 0x16ecb1a)} == {CRT_BEGIN, CRT_END}
    assert all(rip_target(code[k], 0) == JUMP_TABLES for k in (0x208f57, 0x2a4206, 0x2a421f))
    assert [code[k].operands[1].imm for k in (0x208f57, 0x2a4206, 0x2a421f)] == [1, 1, 2]
    return dict(dll_sha256=REFERENCE_SHA256, module_sha256=MODULE_HASH, shipped_profile=TRACE,
                shipped_sha256=prior['shipped_sha256'], load_addresses=BASES, instructions=spans,
                startup=run['startup'], expanded_profile=run['expanded_profile'], jump_tables_after_lifting=2,
                cold_dispatch_input=cold['compiler']['dispatch_input'], initialized_dispatch_input=hot['dispatch_input'],
                stages=hot['stages'], functions_recovered=cold['compiler']['omitted_source_rvas'],
                table_jumps_with_owner_at_dispatch=hot['table_jumps_with_owner_at_dispatch'],
                switch_control=run['switch_control'],
                scope=['Offline execution of the original compiler initializers in PE table order, with the original '
                       'TLS template, one modeled processor group and redirected standard streams.',
                       'The comparison covers the original compiler through entry to its optimization dispatcher. '
                       'The exception reader, source selection and 278 named imports match the control.',
                       'The focused comparison retains the shipped profile and all other initialized settings. It follows '
                       'the first Mono switch through the thirteen default pass invocations when its function survives.'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('tables', type=Path)
    cli.add_argument('--members', required=True, type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    module = args.module or args.dll.resolve().parent.parent/MODULE_HASH[:16]/MODULE
    image, prior, runs = measure(args.dll, module, args.tables, args.members, placed)
    args.out.write_text(json.dumps(compare(args.dll, image, prior, runs), indent=2)+'\n')


if __name__ == '__main__':
    main()
