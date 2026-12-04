"""Compare Intel's treatment of returning and non-returning callee branches on measured PE profiles."""

import argparse
import ctypes
from functools import partial
import gc
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import struct
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as x

from . import audit_intel_scalar_call_dependency as call
from . import audit_intel_scalar_pe_dependency as scalar
from . import audit_intel_zlib_compilation as z
from .audit_package_mono_compiler_intake import block_vector
from .audit_package_mono_module_discovery import independent_decode
from .llvm19_mc import build_encoder
from .scalar_loop_execution import matching_state, round_integer_to_binary32, stack_loop_result


EXCEPTIONAL_INPUT = 0x00abcdef


def observe_regions(machine):
    records, blocks, positions = [], {}, {}

    def members(address, stride):
        table, count, _, capacity = machine.get(address, 'Q3I')
        rows = [row for i in range(capacity) if (row := machine.get(table + stride * i, f'{stride // 8}Q'))[0] in blocks]
        assert len(rows) == count
        return rows

    def inspect(vm, pc, size, site):
        if site == 0x37726C:
            record = vm.reg_read(x.UC_X86_REG_R12)
            function, = machine.get(record, 'Q')
            blocks.clear()
            positions.clear()
            for i, ptr in enumerate(block_vector(machine, function + 0x3e0)):
                blocks[ptr] = i
                start, end = machine.get(ptr, '2Q')
                positions.update((row, (i, j)) for j, row in enumerate(range(start, end, 32)))
            returns = sorted(positions[row] for ptr, row in members(record + 0x18, 16))
            nonreturning = sorted(blocks[ptr] for (ptr,) in members(record + 0x30, 8))
            records.append(dict(return_sites=returns, nonreturning_exits=nonreturning, postdominator_tests=[],
                                nested_call_positions=[]))
        elif site == 0x3774D6:
            frame = vm.reg_read(x.UC_X86_REG_RBP)
            block, = machine.get(frame + 8, 'Q')
            terminal, = machine.get(frame + 0xc0, 'Q')
            present = bool((vm.reg_read(x.UC_X86_REG_RAX) >> vm.reg_read(x.UC_X86_REG_RDX)) & 1)
            records[-1]['postdominator_tests'].append((blocks[block], blocks[terminal], present))
        elif site == 0x37758E:
            retained = members(vm.reg_read(x.UC_X86_REG_RSP) + 0x58, 8)
            records[-1]['region_blocks'] = sorted(blocks[ptr] for (ptr,) in retained)
        elif vm.reg_read(x.UC_X86_REG_AL):
            records[-1]['nested_call_positions'].append(positions[vm.reg_read(x.UC_X86_REG_RBX)])

    machine.watch((0x37726C, 0x3774D6, 0x37758E, 0x37763C), inspect)
    return dict(**call.observe_provenance(machine), native_callee_regions=records)


def check_alternate(entry, pair, *, traps):
    vectors = hashlib.shake_256(b'callee alternate entry').digest(512)
    state = vectors + struct.pack('<QII', 1, EXCEPTIONAL_INPUT, 0x1f80)
    if traps:
        # Only this fixed fixture's deliberately trapping input runs inside the child.
        signals = []
        for function in pair:
            pid = os.fork()
            if pid == 0:
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                signal.signal(signal.SIGILL, signal.SIG_DFL)
                function(state, ctypes.create_string_buffer(556))
                os._exit(0)
            _, status = os.waitpid(pid, 0)
            assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGILL
            signals.append(signal.Signals(os.WTERMSIG(status)).name)
        return dict(source=signals[0], linked=signals[1])
    output = matching_state(pair, state, 556, (entry, EXCEPTIONAL_INPUT))
    rax, counter, balance, flags, mxcsr, frame = struct.unpack_from('<4QIq', output, 512)
    converted, _, inexact = round_integer_to_binary32(EXCEPTIONAL_INPUT, 0)
    expected = bytearray(vectors)
    if entry == 'driver':
        square, inexact = stack_loop_result(EXCEPTIONAL_INPUT, 1, 0, False)
        lanes = vectors[4:16] + bytes(16)
        expected[32:64] = struct.pack('<I', converted) + lanes
        expected[64:96] = struct.pack('<I', square) + lanes
        expected[96:128] = vectors[16:32] + bytes(16)
        assert (rax, counter, frame) == (square, 0, -56)
    else:
        expected[32:64] = struct.pack('<I', converted) + vectors[68:80] + bytes(16)
        assert (rax, counter, flags, frame) == (EXCEPTIONAL_INPUT, 1, 0x44, -8)
    assert output[:512] == expected and balance == 0 and mxcsr == (0x1f80 | (int(inexact) << 5))
    return dict(source='returned', linked='returned', state_sha256=z.sha(output[:536] + output[544:]))


def check_region(run, exports, backedges, nested, traps):
    if backedges == 9_999:
        assert not run['native_callee_regions']
        call.compare_decision(run, exports, True, True, backedges)
        return
    original, = run['native_callee_regions']
    region, = run['compiler']['decisions']['false_dependency']['admitted_loops']
    callee, = region['callees']
    assert (callee['rva'], callee['blocks'], callee['nested_calls']) == (exports['kernel'], 4, int(nested))
    for key in ('return_sites', 'nonreturning_exits', 'region_blocks'):
        assert callee[key] == original[key], (key, callee[key], original[key])
    assert original['return_sites'] == ([(1, 1)] if traps else [(1, 1), (3, 1)])
    assert original['nonreturning_exits'] == ([3] if traps else [])
    assert original['region_blocks'] == ([0, 1] if traps else [0, 1, 2, 3])
    assert sorted(original['postdominator_tests']) == ([(i, 3, i >= 2) for i in range(4)] if traps else [])
    if nested and not traps:
        assert original['nested_call_positions'] == [(2, 3)]
        assert region['call_admission'] == 'rejected' and 'scalar' not in region
        assert not run['native_evaluations'] and not run['native_edits'] and not run['native_markers']
    else:
        assert not original['nested_call_positions']
        call.compare_decision(run, exports, True, True, backedges, nested_calls=int(nested))


def case(image, cc, root, tool, *, balanced, nested, traps):
    defs = ('-DMULTIPLE_EXITS=1', '-DCALLEE_CONVERT=1', '-DSPLIT_CALL=1', f'-DBALANCED_EXITS={int(balanced)}',
            f'-DNESTED_CALL={int(nested)}', f'-DNONRETURNING_EXIT={int(traps)}')
    module, raw, section, exports = scalar.compile_fixture(root, cc, False, False, fixture=call.FIXTURE, definitions=defs)
    text = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
    decoded = independent_decode(text, section.VirtualAddress)
    controls = {}
    for backedges in (9_999, 10_000):
        inputs = [(50 if i == 0 and backedges == 9_999 else 51, i + 1) for i in range(200)]
        wire, trace = scalar.trace_calls(module, raw, section, exports, inputs)
        calls = sum(n for n, _ in inputs)
        returns = sorted(n for pc, target, n, _ in trace['branches'] if pc >= exports['kernel'] > target)
        assert returns == ([calls // 2, calls - calls // 2] if balanced else [calls])
        runs = []
        for loaded in z.BASES:
            with TemporaryDirectory(dir=root) as directory:
                run = scalar.compile_profile(image, module, raw, section, exports, wire, decoded, loaded, tool, Path(directory),
                                             double=False, invariant=False, inspect=observe_regions,
                                             execute=partial(call.check_hardware, callee_converts=True,
                                                             inspect_entries=partial(check_alternate, traps=traps)))
                check_region(run, exports, backedges, nested, traps)
                runs.append(run)
            gc.collect()
        assert runs[0] == runs[1]
        controls[backedges] = dict(trace=trace, sampled_return_counts=returns, **runs[0])
    low, high = controls.values()
    assert (low['compiler']['linked_sha256'] == high['compiler']['linked_sha256']) == (nested and not traps)
    assert low['hardware']['state_sha256'] == high['hardware']['state_sha256']
    assert low['hardware']['alternate_path'] == high['hardware']['alternate_path']
    return dict(source_sha256=z.sha(raw), source_text_sha256=z.sha(text), exports=exports, controls=controls)


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    shapes = (('balanced_returns', True, False, False), ('cold_return', False, False, False),
              ('cold_trap', False, False, True), ('nested_return', False, True, False), ('nested_trap', False, True, True))
    with TemporaryDirectory() as directory:
        root = Path(directory)
        tool = build_encoder(root)
        cases = {name: case(image, cc, root, tool, balanced=balanced, nested=nested, traps=traps)
                 for name, balanced, nested, traps in shapes}
    for count in (9_999, 10_000):
        for key in ('branches', 'intervals', 'instructions'):
            traces = [cases[name]['controls'][count]['trace'][key] for name, balanced, _, _ in shapes if not balanced]
            assert all(t == traces[0] for t in traces)
    return dict(dll_sha256=z.REFERENCE_SHA256, load_addresses=z.BASES, cases=cases)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
