"""Follow scalar dependency scoring from a measured Windows PE through linked code and hardware execution."""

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

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, x86_const as x

from ibot.reference.branch_profile_writer import write_file_hash_profile
from . import audit_intel_zlib_compilation as z
from .audit_intel_false_dep_pipeline import BASELINE, TRIAL
from .audit_intel_false_dep_recovery import superregisters
from .audit_intel_false_dep_resource_order import VISIT_RESOURCE, key_at
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_compiler_intake import FRAME, binary_functions, block_vector
from .audit_package_mono_module_discovery import independent_decode
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder, register_parents
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build
from .scalar_loop_execution import check_hardware
from .zlib_workload import BranchTrace


FIXTURE = Path(__file__).with_name('fixtures') / 'scalar_dependency_loop.S'
NAME = 'scalar-loop.dll'


def compile_fixture(directory, cc, double, invariant, *, last_arm=None, stack_source=None, fixture=None, definitions=(),
                    filename=NAME, export_prefix='scalar'):
    path = directory / filename
    subprocess.run([cc, '-shared', '-nostdlib', f'-DDOUBLE_PRECISION={int(double)}', f'-DINVARIANT_MERGE={int(invariant)}',
                    f'-DDIAMOND={int(last_arm is not None)}', f'-DOVERWRITE_LAST={int(last_arm == "overwrite")}',
                    f'-DSTACK_SOURCE={int(stack_source is not None)}', f'-DSTACK_FEEDBACK={int(stack_source == "feedback")}',
                    f'-DSTACK_READ_MODIFY_WRITE={int(stack_source == "read_modify_write")}',
                    f'-Wl,--entry,{export_prefix}_driver,--image-base,0x240000000,--no-insert-timestamp,--strip-all,--export-all-symbols',
                    *definitions, '-o', path, fixture or FIXTURE], check=True)
    raw = path.read_bytes()
    module = pefile.PE(data=raw)
    text, = (s for s in module.sections if s.IMAGE_SCN_MEM_EXECUTE)
    exports = {s.name.decode().removeprefix(export_prefix + '_'): s.address for s in module.DIRECTORY_ENTRY_EXPORT.symbols}
    assert exports.keys() == {'driver', 'kernel'} and module.OPTIONAL_HEADER.AddressOfEntryPoint == exports['driver']
    return module, raw, text, exports


def trace_calls(module, raw, section, exports, inputs, *, filename=NAME):
    base = module.OPTIONAL_HEADER.ImageBase
    trace = BranchTrace(base)
    guest = Uc(UC_ARCH_X86, UC_MODE_64)
    guest.mem_map(base, module.OPTIONAL_HEADER.SizeOfImage)
    guest.mem_write(base, module.get_memory_mapped_image())
    temporary = 0x33330000
    guest.mem_map(temporary, 0x10000)
    sp, vectors = temporary + 0x8008, temporary + 0x2000
    guest.mem_write(sp, struct.pack('<Q', temporary))
    guest.mem_write(vectors, bytes(range(32)))
    first = base + section.VirtualAddress
    guest.hook_add(UC_HOOK_CODE, lambda vm, pc, size, _: trace.observe(vm, pc, size),
                   begin=first, end=first+section.Misc_VirtualSize-1)
    for count, integer in inputs:
        for reg, value in ((x.UC_X86_REG_RSP, sp), (x.UC_X86_REG_ECX, count), (x.UC_X86_REG_EDX, integer),
                           (x.UC_X86_REG_R8, vectors)):
            guest.reg_write(reg, value)
        guest.emu_start(base+exports['driver'], temporary, count=1000)
        assert (guest.reg_read(x.UC_X86_REG_RIP), guest.reg_read(x.UC_X86_REG_RSP),
                guest.reg_read(x.UC_X86_REG_RCX)) == (temporary, sp+8, 0)
        trace.leave()
    branches = [(a, b, n, 0) for (a, b), n in sorted(trace.branches.items())]
    intervals = [(a, b, n) for (a, b), n in sorted(trace.intervals.items())]
    wire = write_file_hash_profile(filename, hashlib.sha512(raw).digest(), branches, intervals)
    return wire, dict(branches=branches, intervals=intervals, instructions=trace.visits, sha256=z.sha(wire))


def measure_profile(module, raw, section, exports, backedges):
    inputs = ((50 if i == 0 and backedges == 9_999 else 51, i+1) for i in range(200))
    wire, trace = trace_calls(module, raw, section, exports, inputs)
    assert sorted(n for _, _, n, _ in trace['branches']) == [200, 200, backedges]
    return wire, trace


def observe_scores(machine, *, stack=False):
    sites = json.loads((z.EVIDENCE / 'pass-sequence.json').read_bytes())['pass_sites']
    entry, = (int(k) for k, v in sites.items() if v['name'] == 'AngelFireFalseDepBreaker')
    positions = {}
    evaluations = []
    edits = Counter()

    def observe(vm, pc, size, site):
        if site == entry:
            context, = machine.get(FRAME+0x820, 'Q')
            for rva, ptr in binary_functions(machine, context).items():
                for ordinal, block in enumerate(block_vector(machine, ptr+0x3e0)):
                    start, end = machine.get(block, '2Q')
                    positions.update(((block, row), [rva, ordinal, i]) for i, row in enumerate(range(start, end, 32)))
        elif site in (0x36CDE8, 0x36D05B):
            evaluations.append(dict(stage='baseline' if site == 0x36CDE8 else 'trial', registers=[]))
        elif site == VISIT_RESOURCE:
            kind, value = key_at(machine, vm.reg_read(x.UC_X86_REG_RDI))
            if stack:
                evaluations[-1].setdefault('resources', []).append((kind, value))
            if kind == 0:
                evaluations[-1]['registers'].append(value)
            else:
                assert stack
        elif site in (BASELINE, TRIAL):
            assert vm.reg_read(x.UC_X86_REG_AL) and evaluations[-1]['stage'] == ('baseline' if site == BASELINE else 'trial')
            start, count = machine.get(vm.reg_read(x.UC_X86_REG_RBP)-0x40, 'QI')
            evaluations[-1]['path'] = [positions[machine.get(start+16*i, '2Q')] for i in range(count)]
        else:
            edits['merge_operand' if site == 0x36DAD9 else 'lane_restore'] += 1

    machine.watch((entry, 0x36CDE8, 0x36D05B, VISIT_RESOURCE, BASELINE, TRIAL, 0x36DAD9, 0x36DB2D), observe)
    return evaluations, edits


def compile_profile(image, module, raw, section, exports, wire, decoded, loaded, tool, directory, *, double, invariant,
                    diamond=False, stack_source=None, inspect=None, execute=None):
    source = build(module, section, decoded, wire, tool, loaded)
    predicted = predict(source, tool)
    blocks, forms, order, _, decisions = predicted
    assert source.functions.keys() == set(exports.values())
    output = (module.OPTIONAL_HEADER.SizeOfImage+65535) & -65536
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, loaded, output)
    source_offsets = {name: rva-section.VirtualAddress for name, rva in exports.items()}
    linked_offsets = {name: ranges[rva][0][0] for name, rva in exports.items()}
    inputs = directory, module.get_data(section.VirtualAddress, section.Misc_VirtualSize), source_offsets, built[-1], linked_offsets
    hardware = execute(*inputs) if execute else check_hardware(*inputs, double=double, invariant=invariant, diamond=diamond,
                                                              stack_source=stack_source)
    machine, discovery, _ = z.initialize_compiler(image, module, raw, section, wire, decoded, loaded, filename=NAME)
    assert source.evidence['selected'] == discovery['filters']['frequency_retained']
    compare_entry(source, InlineGraph(machine, image), module, loaded)
    evaluated, edits = observe_scores(machine, stack=stack_source is not None)
    extra = inspect(machine) if inspect else {}
    compiler = verify_native_prediction(machine, image, module, section, predicted, built, ranges)
    return dict(compiler=compiler, native_evaluations=evaluated, native_edits=dict(edits),
                entry_offsets=linked_offsets, hardware=hardware, **extra)


def compare(image, module, raw, section, exports, wire, decoded, loaded, tool, directory, *, backedges, double, invariant):
    result = compile_profile(image, module, raw, section, exports, wire, decoded, loaded, tool, directory,
                             double=double, invariant=invariant)
    evaluated, edits = result['native_evaluations'], result['native_edits']
    assert result['compiler']['decisions']['inlined_sites'] == 1
    loops = result['compiler']['decisions']['false_dependency']
    assert loops['natural_loops'] == 2
    if backedges < 10_000:
        assert loops['admitted_loops'] == [] and not evaluated and not edits
    else:
        region, = loops['admitted_loops']
        assert (region['rva'], region['backedges']) == (exports['driver'], backedges)
        scalar = region['scalar']
        paths = [scalar['baseline_path'], *(r['path'] for r in scalar['trials'])]
        for path, original in zip(paths, evaluated, strict=True):
            assert scalar['carried_registers'] == original['registers']
            assert all(owner == region['rva'] for owner, _, _ in original['path'])
            assert [i for _, _, i in original['path']] == path
        if invariant:
            assert paths == [[]] and not edits
        else:
            assert paths == [[1, 0], []] and scalar['trials'][0]['installed']
            assert scalar['trials'][0]['restore_before'] == 1 and edits == {'lane_restore': 1, 'merge_operand': 1}
    return result


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    cases, binaries = {}, {}
    with TemporaryDirectory() as temp:
        root = Path(temp)
        tool = build_encoder(root)
        assert subprocess.check_output([tool, '--version'], text=True).strip() == '19.1.7'
        names, parents = register_parents(tool)
        vendor_names, _, _ = decode_aliases(image)
        # Register zero is LLVM's NoRegister sentinel and has no physical parent.
        assert names == vendor_names and parents[1:] == superregisters(image)[1:]
        for name, double, invariant in (('single_cycle', False, False), ('single_invariant', False, True),
                                        ('double_cycle', True, False)):
            module, raw, section, exports = compile_fixture(root, cc, double, invariant)
            text = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
            decoded = independent_decode(text, section.VirtualAddress)
            binaries[name] = text
            controls = {}
            for count in (9_999, 10_000):
                wire, trace = measure_profile(module, raw, section, exports, count)
                runs = []
                for loaded in z.BASES:
                    with TemporaryDirectory(dir=root) as folder:
                        run = compare(image, module, raw, section, exports, wire, decoded, loaded, tool, Path(folder),
                                      backedges=count, double=double, invariant=invariant)
                    runs.append(run)
                    gc.collect()
                assert runs[0] == runs[1]
                controls[count] = dict(trace=trace, **runs[0])
            unchanged = controls[9_999]['compiler']['linked_sha256'] == controls[10_000]['compiler']['linked_sha256']
            assert unchanged == invariant
            cases[name] = dict(source_sha256=z.sha(raw), source_text_sha256=z.sha(text), exports=exports, controls=controls)
    assert sum(a != b for a, b in zip(binaries['single_cycle'], binaries['single_invariant'], strict=True)) == 1
    return dict(dll_sha256=z.REFERENCE_SHA256, llvm_version='19.1.7', checked_register_parents=len(parents)-1,
                load_addresses=z.BASES, cases=cases)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
