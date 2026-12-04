"""Measure how Intel classifies address operands of an ordinary Windows arithmetic callback."""

import argparse
import gc
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as x

from ibot.reference.decoded_call_promotion import annotation_value
from . import audit_intel_profiled_table_addressing as tables
from . import audit_package_mono_module_discovery as discovery
from .audit_intel_pass_dispatch import observe_instruction_ranges

MODULE = 'profiled-callback.dll'
FIXTURE = Path(__file__).with_name('fixtures') / 'profiled_callback_operand.S'
FORMS = ('rip_slot', 'absolute_slot', 'register_base', 'loaded_register', 'index_scale_1', 'index_scale_2',
         'index_scale_4', 'index_scale_8', 'displaced_index_scale_1', 'displaced_index_scale_8', 'displaced_base')
INPUTS = tuple(range(96)) + tuple(range(0xfffffff0, 0x100000000))


def expected(n, guard):
    result = n + 5 if guard and n & 1 else (5 * (3 * n + 11) + 19) ^ 0x401
    return (result + 43) & 0xffffffff


def inspect_operands(dll, vendor):
    code, ranges = observe_instruction_ranges(dll, vendor, {
        'base_segment_scale_index': (0x3a945a, 0x3a9495), 'indexed_operand_width': (0x3a94e6, 0x3a94fe),
        'classifier_result_and_memory_record': (0x297579, 0x297594),
        'choose_indirect_action': (0x2a3855, 0x2a3871), 'memory_tail_opcode_and_tag': (0x3a22c3, 0x3a22d7),
    })
    assert code[0x3a945a].op_str == 'ecx, ecx' and code[0x3a945e].op_str == 'ecx, esi'
    assert code[0x3a9466].op_str == 'dword ptr [rsp + 0x78], 0'
    assert code[0x3a94f9].op_str == 'rdx, rax'
    assert code[0x29758b].op_str == 'rax, rax' and code[0x29758e].operands[0].imm == 0x29779d
    assert code[0x3a22c3].operands[1].imm == 0x7a0 and code[0x3a22d0].operands[0].imm == 0x30e2d0
    return ranges


def compare(directory, vendor, module, raw, section, exports, decoded, wire, profile, tool, loaded, form, guard):
    compiler = tables.compiler
    native = discovery.replay(vendor, module, section, wire, decoded, loaded, filename=MODULE)
    writer = compiler.writer
    machine = writer.ModuleCompiler(vendor, module, raw, loaded, filename=MODULE)
    writer.initialize_handler_cache(machine, vendor)
    decisions, converted = {}, []

    def observe(vm, pc, size, site):
        if site == 0x297579:
            decisions['classifier'] = vm.reg_read(x.UC_X86_REG_AL)
            rbp = vm.reg_read(x.UC_X86_REG_RBP)
            decisions['memory_record'] = bool(machine.get(rbp - 0x70, 'Q')[0])
        elif site == 0x2a385a:
            decisions['intake_result'] = vm.reg_read(x.UC_X86_REG_AL)
        else:
            sp = vm.reg_read(x.UC_X86_REG_RSP)
            converted.append((site, machine.get(sp + 0x28, 'Q')[0] - machine.base))

    hooks = machine.watch((0x297579, 0x2a385a, 0x3a22c3, 0x3a22e2), observe)
    writer.replay_compiler(machine, vendor, module, section, wire, decoded, native, loaded)
    for hook in hooks:
        machine.vm.hook_del(hook)
    source = tables.build(module, section, decoded, wire, tool, loaded)
    tables.compare_entry(source, tables.InlineGraph(machine, vendor), module, loaded)
    assert set(source.functions) == set(exports.values()) and not native['compiler']['tables_after_frequency']
    owner = source.functions[exports['choose']]
    block, = (b for b in owner.blocks if b.dynamic_branch)
    jump = block.code[-1]
    tail = annotation_value(jump, 4) == 1
    assert tail == owner.translatable == (guard != 1 or form in (0, 1, 7, 9))
    assert len(converted) == int(tail)
    samples, = source.profile_entries(jump)
    assert source.symbols[samples.symbol].function == exports['arithmetic'] and samples.count == (48 if guard else 96)

    predicted = tables.predict(source, tool)
    blocks, forms, order, stages, optimization = predicted
    output = machine.output - loaded
    built, ranges = tables.rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output)
    original = tables.verify_native_prediction(machine, vendor, module, section, predicted, built, ranges)
    assert len(stages[1:]) == 13
    mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=loaded)

    def result(n):
        return expected(n, guard)

    def check(image, entry, *, linked=b''):
        trace = tables.InstructionPaths(loaded)
        execution = tables.execute(raw, loaded, entry, [(n, 0, result(n)) for n in INPUTS],
                                   trace=trace, linked=linked, output=output)
        hardware, reached = tables.hardware_paths(directory, image, entry, INPUTS, result, fixture_base=loaded)
        trace.compare(hardware)
        return hardware, reached, execution

    driver = exports['driver']
    before, _, baseline = check(mapped, driver)
    assert before.paths[:96] == profile.paths
    linked = built[-1]
    after, reached, executed = check(mapped.ljust(output, b'\0') + linked, output + ranges[driver][0][0], linked=linked)
    assert baseline['returns_sha256'] == executed['returns_sha256']
    target = exports['arithmetic']
    by_entry = (reached[target], reached[output + ranges[target][0][0]])
    assert sum(by_entry) == (len(INPUTS)//2 if guard else len(INPUTS))
    return dict(decoder=decisions, tail_rewrite=converted, jump_opcode=jump.opcode, tail=tail, complete_cfg=owner.translatable,
                sampled_target_count=samples.count, inlined_sites=optimization['inlined_sites'], linked_bytes=len(linked),
                linked_sha256=original['linked_sha256'], original_function_calls=by_entry[0], translated_function_calls=by_entry[1],
                returns_sha256=executed['returns_sha256'], original_path_sha256=before.digest(), compiled_path_sha256=after.digest())


def audit(dll, cc):
    assert tables.compiler.sha(dll.read_bytes()) == tables.compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    ranges = inspect_operands(dll, vendor)
    cases = {}
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        tool = tables.build_encoder(directory)
        llvm = subprocess.check_output([tool, '--version'], text=True).strip()
        assert llvm == '19.1.7'
        controls = [(form, 1) for form in range(len(FORMS))] + [(form, guard) for guard in (0, 2) for form in (2, 3)]
        for form, guard in controls:
            flags = (f'-DFORM={form}', f'-DGUARD={guard}')
            module, raw, section, exports = tables.compile_numerical_dll(directory, cc, MODULE, FIXTURE, '', flags=flags,
                                                                         preferred_base=tables.BASES[0])
            decoded = discovery.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize),
                                                  section.VirtualAddress)
            wire, profile, _ = tables.measure_profile(raw, module, exports, [(n, 0, expected(n, guard)) for n in range(96)],
                                                       filename=MODULE, trace_factory=tables.InstructionPaths)
            runs = []
            for base in tables.BASES:
                runs.append(compare(directory, vendor, module, raw, section, exports, decoded, wire, profile, tool, base, form, guard))
                gc.collect()
            first, second = runs
            assert all(first[k] == second[k] for k in first if k != 'linked_sha256')
            key = FORMS[form] + ('_single_block' if guard == 0 else '_epilogue' if guard == 2 else '')
            hashes = [row['linked_sha256'] for row in runs]
            common = {k: v for k, v in first.items() if k != 'linked_sha256'}
            cases[key] = dict(pe_sha256=tables.compiler.sha(raw), profile_sha256=tables.compiler.sha(wire),
                              linked_sha256=hashes, **common)
    return dict(dll_sha256=tables.compiler.REFERENCE_SHA256, llvm_version=llvm, instruction_ranges=ranges,
                load_addresses=tables.BASES, stock_passes=13, checked_calls_per_placement=len(INPUTS), cases=cases,
                scope='Stock offline compiler. Windows arithmetic calls executed on x86-64 hardware and in emulation.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2) + '\n')
