"""Follow Intel's optional streaming-store pass from a Windows PE to executed linked code."""

import argparse
from collections import Counter
import gc
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, x86_const as x

from . import audit_intel_zlib_compilation as z
from . import audit_intel_false_dep_admission as false_dep
from .audit_intel_ntstore import DEFAULT_THRESHOLD, THRESHOLD_RVA
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_scalar_pe_dependency import compile_fixture, trace_calls
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_early_cfg import EarlyBlocks
from .audit_package_mono_module_discovery import independent_decode
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .nt_store_execution import check_hardware
from .nt_store_profile import trace_profile
from .pe_profile_dispatch import predict
from .pe_profile_intake import build


NAME = 'nt-store.dll'
FIXTURE = Path(__file__).with_name('fixtures') / 'nt_store_loop.S'
PASS = 'AngelFireNtStoreOptimizer'
OPTION = 'DoNtStoreOptimizer'


def guard_paths(linked, ranges):
    base = 0x100000
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    vm.mem_map(base, (len(linked) + 4095) & -4096)
    vm.mem_write(base, linked)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    paths = []
    for owner, fragments in ranges.items():
        for begin, end in filter(None, fragments):
            instructions = list(decoder.disasm(linked[begin:end], base + begin))
            for test, branch in zip(instructions, instructions[1:]):
                if (test.mnemonic, test.op_str) != ('test', 'r8, 0x1f'):
                    continue
                assert branch.mnemonic in ('je', 'jne')
                stores = []
                for offset in (0, 1, 16, 31):
                    vm.reg_write(x.UC_X86_REG_R8, 0x200000 + offset)
                    vm.emu_start(test.address, base + len(linked), count=2)
                    pc = vm.reg_read(x.UC_X86_REG_RIP)
                    seen = set()
                    while True:
                        assert base <= pc < base + len(linked) and pc not in seen
                        seen.add(pc)
                        row = next(decoder.disasm(linked[pc-base:pc-base+15], pc, count=1))
                        if row.mnemonic in ('vmovntdq', 'vmovdqu'):
                            break
                        assert row.mnemonic in ('nop', 'jmp')
                        pc = row.operands[0].imm if row.mnemonic == 'jmp' else pc + row.size
                    assert row.mnemonic == ('vmovdqu' if offset else 'vmovntdq')
                    stores.append((offset, pc-base, row.mnemonic))
                paths.append(dict(function_rva=owner, test_offset=test.address-base, stores=stores))
    return paths


def observe_kernel(machine, image, kernel):
    sites = json.loads((z.EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    (start, end), = ((int(k), s['return_rva']) for k, s in sites.items() if s['name'] == PASS)
    states, capture = {}, None

    def observe(vm, pc, size, site):
        nonlocal capture
        if site == start:
            capture = EarlyBlocks(machine, image)
        else:
            capture.register_blocks()
        state = capture.snapshot()
        blocks = []
        for label, _, _, offset, count, successors, weights, code in state['functions'][kernel][-1]:
            blocks.append(dict(label=label, offset=offset, count=count, successors=successors, profiles=weights,
                               instructions=[state['forms'][i][0] for i in code]))
        states['before' if site == start else 'after'] = blocks

    machine.watch((start, end), observe)
    return states


def compare(image, module, raw, section, exports, wire, decoded, loaded, tool, directory, *, visits, enabled, width):
    source = build(module, section, decoded, wire, tool, loaded)
    predicted = predict(source, tool, ntstore=enabled)
    blocks, forms, order, _, _ = predicted
    output_rva = (module.OPTIONAL_HEADER.SizeOfImage + 65535) & -65536
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output_rva)
    machine, discovery, _ = z.initialize_compiler(image, module, raw, section, wire, decoded, loaded, filename=NAME)
    compare_entry(source, InlineGraph(machine, image), module, loaded)
    assert source.evidence['selected'] == discovery['filters']['frequency_retained']
    settings, = machine.get(machine.base + OPTIONS_GLOBAL, 'Q')
    option, = machine.get(settings + 0x230, 'Q')
    assert machine.get(option + 0x30, 'I') == (0,)
    assert machine.get(machine.base + THRESHOLD_RVA, 'I') == (DEFAULT_THRESHOLD,)
    if enabled:
        machine.put(option + 0x30, 'I', 1)
    native = observe_kernel(machine, image, exports['kernel'])
    loop_checks = Counter()

    def count_loop(vm, pc, size, site):
        loop_checks[site] += 1

    machine.watch((false_dep.ENTRY, false_dep.PROFILE), count_loop)
    compiler = verify_native_prediction(machine, image, module, section, predicted, built, ranges,
                                        settings={OPTION: int(enabled)})
    loops = compiler['decisions']['false_dependency']
    assert loop_checks[false_dep.ENTRY] == loops['natural_loops']
    assert loop_checks[false_dep.PROFILE] == len(loops['admitted_loops'])
    paths = guard_paths(built[-1], ranges)
    active = enabled and visits >= DEFAULT_THRESHOLD
    assert bool(paths) == active and len(compiler['stages']) - 1 == 13 + int(enabled)
    if enabled:
        body, = (b for b in native['before'] if b['label'] in b['successors'])
        assert body['count'] == visits
        stores = Counter(op for b in native['after'] for op in b['instructions'])
        assert stores['VMOVNTDQYmr' if width == 32 else 'VMOVNTDQmr'] == 2 * int(active)
        assert len(native['after']) - len(native['before']) == int(active)
        assert native['before'] == native['after'] or active
    else:
        assert not native
    source_offsets = {k: v-section.VirtualAddress for k, v in exports.items()}
    linked_offsets = {k: ranges[v][0][0] for k, v in exports.items()}
    hardware = check_hardware(directory, module.get_data(section.VirtualAddress, section.Misc_VirtualSize),
                              source_offsets, built[-1], linked_offsets, store_bytes_per_iteration=2*width)
    return dict(compiler=compiler, kernel_at_pass=native, guard_paths=paths, hardware=hardware)


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    traces, cases = {}, []
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = build_encoder(directory)
        version = subprocess.check_output([tool, '--version'], text=True).strip()
        assert version == '19.1.7'
        for width in (16, 32):
            module, raw, section, exports = compile_fixture(
                directory, cc, False, False, fixture=FIXTURE, definitions=(f'-DWIDE_STORES={int(width == 32)}',),
                filename=NAME, export_prefix='nt')
            text = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
            decoded = independent_decode(text, section.VirtualAddress)
            traces[width] = {}
            controls = {}
            for visits in (DEFAULT_THRESHOLD - 1, DEFAULT_THRESHOLD):
                inputs = [(visits - 99900, 0)] + [(100, 0)]*999
                wire, trace = trace_profile(directory, module, raw, section, exports, inputs, filename=NAME,
                                            store_bytes_per_iteration=2*width)
                traces[width][visits] = trace
                if width == 16:
                    emulated, _ = trace_calls(module, raw, section, exports, inputs, filename=NAME)
                    assert emulated == wire
                else:
                    for field in ('branches', 'intervals', 'instructions'):
                        assert trace[field] == traces[16][visits][field]
                for enabled in ((True,) if visits < DEFAULT_THRESHOLD else (False, True)):
                    key = f'{visits}_' + ('enabled' if enabled else 'default')
                    runs = []
                    for loaded in z.BASES:
                        runs.append(compare(image, module, raw, section, exports, wire, decoded, loaded, tool, directory,
                                            visits=visits, enabled=enabled, width=width))
                        gc.collect()
                    assert runs[0] == runs[1]
                    controls[key] = dict(profile_sha256=z.sha(wire), **runs[0])
            below, default, active = (controls[k]['compiler']['linked_sha256'] for k in
                                      ('99999_enabled', '100000_default', '100000_enabled'))
            assert below == default != active
            cases.append(dict(store_bytes=width, module_sha256=z.sha(raw), text_sha256=z.sha(text), controls=controls))
    return dict(dll_sha256=z.REFERENCE_SHA256, llvm_version=version, load_addresses=z.BASES, cases=cases,
                measured_source_traces=traces,
                profile_scope='Each source PE ran 1,000 calls on x86-64 hardware per profile. The 128-bit source '
                'also produced identical profile bytes under emulation. Both widths ran source and linked output '
                'on x86-64 hardware.')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
