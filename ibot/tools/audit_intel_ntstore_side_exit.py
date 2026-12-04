"""Compare the Intel non-temporal store loop with a conditional preheader exit."""

import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc, x86_const as x

from . import audit_intel_zlib_compilation as z
from .audit_intel_ntstore import DEFAULT_THRESHOLD, THRESHOLD_RVA
from .audit_intel_ntstore_pass import SETTING_SLOT
from .audit_intel_ntstore_pe import FIXTURE, NAME, OPTION, PASS, observe_kernel
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_scalar_pe_dependency import compile_fixture, trace_calls
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_module_discovery import independent_decode
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build


def run_paths(module, loaded, text, linked, output, exports, ranges):
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    vm.mem_map(loaded, module.OPTIONAL_HEADER.SizeOfImage)
    vm.mem_write(loaded, module.get_memory_mapped_image(ImageBase=loaded))
    vm.mem_map(output, (len(linked) + 4095) & -4096)
    vm.mem_write(output, linked)
    scratch = 0x33330000
    vm.mem_map(scratch, 0x10000)
    sp, buffer = scratch + 0x8008, scratch + 0x2000
    vm.mem_write(sp, struct.pack('<Q', scratch))
    decoder, instructions = Cs(CS_ARCH_X86, CS_MODE_64), {}
    visited = []

    def observe(machine, pc, size, _):
        if pc not in instructions:
            row, = decoder.disasm(bytes(machine.mem_read(pc, size)), pc)
            instructions[pc] = row.mnemonic, row.op_str
        visited.append(instructions[pc])

    for start, size in ((loaded + text.VirtualAddress, text.Misc_VirtualSize), (output, len(linked))):
        vm.hook_add(UC_HOOK_CODE, observe, begin=start, end=start+size-1)

    results = []
    for entry, rva in exports.items():
        for early_exit, offset in ((True, 1), (False, 0), (False, 16)):
            iterations, marker = 5, b'\xa5'
            count = 0 if early_exit else iterations
            destination = buffer + 32 + offset
            expected = marker * (destination-buffer) + b'\xff' * (32*count)
            expected = expected.ljust(256, marker)
            for image, start in (('source', loaded+rva), ('linked', output+ranges[rva][0][0])):
                visited.clear()
                vm.mem_write(buffer, marker * 256)
                for reg, value in ((x.UC_X86_REG_RSP, sp), (x.UC_X86_REG_ECX, iterations),
                                   (x.UC_X86_REG_EDX, int(early_exit)), (x.UC_X86_REG_R8, destination)):
                    vm.reg_write(reg, value)
                vm.emu_start(start, scratch, count=1000)
                assert (vm.reg_read(x.UC_X86_REG_RIP), vm.reg_read(x.UC_X86_REG_RSP), vm.reg_read(x.UC_X86_REG_RCX),
                        vm.reg_read(x.UC_X86_REG_R8)) == (scratch, sp+8, iterations-count, destination+32*count)
                assert bytes(vm.mem_read(buffer, 256)) == expected
                assert visited.count(('test', 'edx, edx')) == 1
                selectors = visited.count(('test', 'r8, 0x1f'))
                assert selectors == (image == 'linked' and not early_exit)
                stores = [name for name, _ in visited if name in ('vmovdqu', 'vmovntdq')]
                # Intel retains the selector's JE in the three-successor block.
                opcode = 'vmovntdq' if image == 'linked' and offset == 16 else 'vmovdqu'
                assert stores == [opcode] * (2*count)
                results.append(dict(entry=entry, early_exit=early_exit, destination_offset=offset, image=image,
                                    selector_executions=selectors, stores=len(stores), opcode=opcode if stores else None))
    return results


def compare(image, module, raw, text, exports, wire, decoded, loaded, tool):
    source = build(module, text, decoded, wire, tool, loaded)
    predicted = predict(source, tool, ntstore=True)
    blocks, forms, order, stages, decisions = predicted
    assert source.functions.keys() == set(exports.values()) and decisions['inlined_sites'] == 0
    assert decisions['ntstore']['rewritten_loops'] == 1 and decisions['ntstore']['rewritten_stores'] == 2
    output_rva = (module.OPTIONAL_HEADER.SizeOfImage + 65535) & -65536
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output_rva)
    machine, discovery, _ = z.initialize_compiler(image, module, raw, text, wire, decoded, loaded, filename=NAME)
    assert source.evidence['selected'] == discovery['filters']['frequency_retained']
    compare_entry(source, InlineGraph(machine, image), module, loaded)
    settings, = machine.get(machine.base + OPTIONS_GLOBAL, 'Q')
    option, = machine.get(settings + SETTING_SLOT, 'Q')
    assert machine.get(option + 0x30, 'I') == (0,)
    assert machine.get(machine.base + THRESHOLD_RVA, 'I') == (DEFAULT_THRESHOLD,)
    machine.put(option + 0x30, 'I', 1)
    kernel = observe_kernel(machine, image, exports['kernel'])
    result = verify_native_prediction(machine, image, module, text, predicted, built, ranges, settings={OPTION: 1})
    guard = kernel['after'][0]
    assert len(guard['successors']) == 3
    assert guard['instructions'][-4:] == ['TEST32rr', 'JCC_1', 'TEST64ri32', 'JCC_1']
    side = kernel['before'][0]['profiles'][0]
    assert guard['profiles'] == [side, (int(side[0] * 0.9), 0), (int(side[0] * 0.1), 0)]
    assert kernel['before'][1]['count'] == DEFAULT_THRESHOLD
    assert [stage['name'] for stage in stages].index(PASS) == 2
    routes = run_paths(module, loaded, text, built[-1], loaded+output_rva, exports, ranges)
    return dict(native_passes=len(stages)-1, pass_guard=guard, symbolic_sha256=result['symbolic_inputs_sha256'],
                unlinked_sha256=result['writer']['unlinked_sha256'], linked_sha256=result['linked_sha256'],
                fragment_ranges_compared=result['fragment_ranges_compared'], executed_paths=routes)


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        module, raw, text, exports = compile_fixture(directory, cc, False, False, fixture=FIXTURE,
                                                     definitions=('-DWIDE_STORES=0', '-DSIDE_EXIT'), filename=NAME,
                                                     export_prefix='nt')
        code = module.get_data(text.VirtualAddress, text.Misc_VirtualSize)
        decoded = independent_decode(code, text.VirtualAddress)
        loop_calls, exit_calls = 1000, 17
        inputs = [(100, 0)] * loop_calls + [(0, 1)] * exit_calls
        wire, _ = trace_calls(module, raw, text, exports, inputs, filename=NAME)
        tool = build_encoder(directory)
        version = subprocess.check_output([tool, '--version'], text=True).strip()
        assert version == '19.1.7'
        runs = [compare(image, module, raw, text, exports, wire, decoded, loaded, tool) for loaded in z.BASES]
    assert runs[0] == runs[1]
    return dict(dll_sha256=z.REFERENCE_SHA256, llvm_version=version, load_addresses=z.BASES, module_sha256=z.sha(raw),
                text_sha256=z.sha(code), profile_sha256=z.sha(wire), profiled_loop_calls=loop_calls,
                profiled_loop_iterations=DEFAULT_THRESHOLD, profiled_early_exit_calls=exit_calls, **runs[0])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
