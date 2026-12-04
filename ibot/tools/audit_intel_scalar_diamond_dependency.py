"""Compare Intel's scalar dependency decision when two paths into a loop join exchange profile counts."""

import argparse
import gc
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_INS_JE, X86_INS_JMP, X86_INS_JNE, X86_OP_IMM
import pefile
from unicorn import x86_const as x

from . import audit_intel_scalar_pe_dependency as scalar
from . import audit_intel_zlib_compilation as z
from .audit_package_mono_compiler_intake import FRAME, binary_functions, block_vector
from .audit_package_mono_module_discovery import independent_decode
from .llvm19_mc import build_encoder


def forward_branches(text, start, last_arm):
    disassembler = Cs(CS_ARCH_X86, CS_MODE_64)
    disassembler.detail = True
    forward = {}
    for row in disassembler.disasm(text, start):
        if (row.id in (X86_INS_JE, X86_INS_JMP, X86_INS_JNE) and row.operands[0].type == X86_OP_IMM
                and row.operands[0].imm > row.address):
            assert row.id not in forward
            forward[row.id] = row.address, row.operands[0].imm
    if last_arm == 'keep':
        return forward[X86_INS_JNE], forward[X86_INS_JMP]
    return forward[X86_INS_JMP], forward[X86_INS_JE]


def observe_join(machine):
    # Intel reads the predecessor's count at the first site and has selected the index at the second.
    read_count, selected = 0x372756, 0x372796
    owners, pending, join = {}, [], {}

    def observe(vm, pc, size, site):
        if site == read_count:
            if vm.reg_read(x.UC_X86_REG_R11) < 2:
                return
            if not owners:
                context, = machine.get(FRAME + 0x820, 'Q')
                for rva, fn in binary_functions(machine, context).items():
                    owners.update((block, (rva, i)) for i, block in enumerate(block_vector(machine, fn+0x3e0)))
            block = vm.reg_read(x.UC_X86_REG_RCX)
            assert vm.reg_read(x.UC_X86_REG_R8D) == len(pending)
            count, = machine.get(block+0x98, 'Q')
            pending.append([*owners[block], count])
        elif pending:
            length, = machine.get(vm.reg_read(x.UC_X86_REG_RSI)+8, 'Q')
            assert length == len(pending) == 2
            choice = vm.reg_read(x.UC_X86_REG_R9D)
            if not join:
                join.update(predecessors=pending.copy(), selected_index=choice, evaluations=0)
            assert pending == join['predecessors'] and choice == join['selected_index']
            join['evaluations'] += 1
            pending.clear()

    machine.watch((read_count, selected), observe)
    return {'native_join': join}


def compare_paths(run, driver, keep_calls, last_arm):
    assert run['compiler']['decisions']['inlined_sites'] == 1
    analysis = run['compiler']['decisions']['false_dependency']
    region, = analysis['admitted_loops']
    assert analysis['natural_loops'] == 2 and (region['rva'], region['blocks'], region['backedges']) == (driver, 4, 10_000)
    join = run['native_join']
    ordinals = region['block_ordinals']
    keep, overwrite = 51*keep_calls, 51*(200-keep_calls)
    expected_counts = (overwrite, keep) if last_arm == 'keep' else (keep, overwrite)
    assert join['predecessors'] == [[driver, ordinal, n] for ordinal, n in zip(ordinals[1:3], expected_counts, strict=True)]
    assert join['evaluations'] > 0 and join['selected_index'] == int(expected_counts[1] >= expected_counts[0])
    score = region['scalar']
    paths = [score['baseline_path'], *(trial['path'] for trial in score['trials'])]
    evaluations = run['native_evaluations']
    for path, native in zip(paths, evaluations, strict=True):
        assert native['registers'] == score['carried_registers']
        assert native['path'] == [[driver, region['block_ordinals'][block], row] for block, row in path]
    if keep_calls < 100 or (keep_calls == 100 and last_arm == 'overwrite'):
        assert paths == [[]] and not run['native_edits']
    else:
        assert len(paths) == 2 and len(paths[0]) == 2 and not paths[1]
        assert paths[0][0][0] != paths[0][1][0]
        trial, = score['trials']
        assert trial['row'] == paths[0][1] and trial['installed'] and trial['restore_before'] == 1
        assert run['native_edits'] == {'merge_operand': 1, 'lane_restore': 1}


def compare_layout(image, root, tool, cc, last_arm):
    controls = {}
    module, raw, section, exports = scalar.compile_fixture(root, cc, False, False, last_arm=last_arm)
    text = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
    decoded = independent_decode(text, section.VirtualAddress)
    keep, overwrite = forward_branches(text, section.VirtualAddress, last_arm)
    for keep_calls in (99, 100, 101):
        inputs = [(51, 2*i + int(i < keep_calls)) for i in range(200)]
        wire, trace = scalar.trace_calls(module, raw, section, exports, inputs)
        assert all(misses == 0 for _, _, _, misses in trace['branches'])
        counts = {(source, target): count for source, target, count, _ in trace['branches']}
        assert len(counts) == 5
        assert counts[keep] == 51*keep_calls and counts[overwrite] == 51*(200-keep_calls)
        assert sorted(count for edge, count in counts.items() if edge not in (keep, overwrite)) == [200, 200, 10_000]
        runs = []
        for loaded in z.BASES:
            with TemporaryDirectory(dir=root) as folder:
                run = scalar.compile_profile(image, module, raw, section, exports, wire, decoded, loaded, tool,
                                             Path(folder), double=False, invariant=False, diamond=True, inspect=observe_join)
                compare_paths(run, exports['driver'], keep_calls, last_arm)
                runs.append(run)
            gc.collect()
        assert runs[0] == runs[1]
        controls[keep_calls] = dict(keep_arm_executions=counts[keep], overwrite_arm_executions=counts[overwrite],
                                    trace=trace, **runs[0])
    return dict(source_sha256=z.sha(raw), source_text_sha256=z.sha(text), exports=exports, controls=controls)


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    with TemporaryDirectory() as directory:
        root = Path(directory)
        tool = build_encoder(root)
        assert subprocess.check_output([tool, '--version'], text=True).strip() == '19.1.7'
        layouts = {last: compare_layout(image, root, tool, cc, last) for last in ('keep', 'overwrite')}
    assert len({run['hardware']['state_sha256'] for layout in layouts.values() for run in layout['controls'].values()}) == 1
    return dict(dll_sha256=z.REFERENCE_SHA256, llvm_version='19.1.7', load_addresses=z.BASES, last_arm=layouts)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
