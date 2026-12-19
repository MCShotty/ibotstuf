"""Follow an actual cross-function scalar dependency through Intel's compiler and both independently linked entries."""

import argparse
from functools import partial
import gc
import hashlib
from itertools import product
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_INS_RET
import pefile
from unicorn import x86_const as x

from . import audit_intel_scalar_pe_dependency as scalar
from . import audit_intel_zlib_compilation as z
from .audit_package_mono_compiler_intake import FRAME, binary_functions, block_vector
from .audit_package_mono_module_discovery import independent_decode
from .llvm19_mc import build_encoder
from .scalar_loop_execution import (INPUTS, direct_kernel_call, entry_pair, matching_state, round_integer_to_binary32,
                                    stack_loop_result, state_library)


FIXTURE = Path(__file__).with_name('fixtures') / 'scalar_dependency_call.S'


def check_hardware(directory, text, source_offsets, linked, linked_offsets, *, callee_converts, inspect_entries=None):
    calls = dict(source=direct_kernel_call(text, source_offsets), linked=direct_kernel_call(linked, linked_offsets))
    handle = state_library(directory, text, source_offsets, linked, linked_offsets, '-DOBSERVE_CALLEE_FRAME=1')
    digest = hashlib.sha256()
    compared = iterations_run = direct_entries = 0
    for entry in ('driver', 'kernel'):
        pair = entry_pair(handle, entry)
        for seed, integer, iterations, rounding in product(range(2), INPUTS, (1, 2, 51), range(4)):
            vectors = bytearray(hashlib.shake_256(bytes([seed])).digest(512))
            struct.pack_into('<f', vectors, 32, 3.5)
            mxcsr = 0x1f80 | (rounding << 13) | seed
            state = bytes(vectors) + struct.pack('<QII', iterations, integer & 0xffffffff, mxcsr)
            output = matching_state(pair, state, 556, (entry, seed, integer, iterations, rounding))
            rax, counter, balance, flags, status, frame = struct.unpack_from('<4QIq', output, 512)
            expected = vectors.copy()
            converted, _, inexact = round_integer_to_binary32(integer, rounding)
            if entry == 'driver':
                square, inexact = stack_loop_result(integer, iterations, rounding, False)
                lanes = vectors[4:16] + bytes(16)
                expected[32:64] = struct.pack('<I', converted) + lanes
                expected[64:96] = struct.pack('<I', square) + lanes
                expected[96:128] = vectors[16:32] + bytes(16)
                assert (rax, counter, frame) == (square, 0, -56)
                iterations_run += iterations
            else:
                if callee_converts:
                    expected[32:64] = struct.pack('<I', converted) + vectors[68:80] + bytes(16)
                else:
                    expected[64:96] = struct.pack('<f', 12.25) + vectors[36:48] + bytes(16)
                    inexact = False
                assert (rax, counter, flags, frame) == (integer & 0xffffffff, iterations, 0x44, -8)
                direct_entries += 1
            assert balance == 0 and output[:512] == expected and status == (mxcsr | (int(inexact) << 5))
            digest.update(output[:536] + output[544:])
            compared += 1
    result = dict(compared_entry_calls=compared, caller_loop_iterations=iterations_run, direct_kernel_calls=direct_entries,
                  direct_calls=calls, vector_bits_per_call=4096, rounding_modes=4, state_sha256=digest.hexdigest())
    if inspect_entries:
        result['alternate_path'] = {entry: inspect_entries(entry, entry_pair(handle, entry)) for entry in ('driver', 'kernel')}
    return result


def observe_provenance(machine):
    markers = []

    def observe(vm, pc, size, site):
        if site == 0x3742C5:
            markers[-1]['accepted'] = bool(vm.reg_read(x.UC_X86_REG_AL))
            return
        context, = machine.get(FRAME+0x820, 'Q')
        owners = {block: (rva, i) for rva, fn in binary_functions(machine, context).items()
                  for i, block in enumerate(block_vector(machine, fn+0x3e0))}
        header = vm.reg_read(x.UC_X86_REG_RCX)
        table, count, deleted, capacity = machine.get(header, 'Q3I')
        assert deleted == 0 and 0 < count <= capacity
        eligible = sorted(owners[ptr] for ptr in machine.get(table, f'{capacity}Q') if ptr in owners)
        assert len(eligible) == count
        markers.append(dict(block=owners[vm.reg_read(x.UC_X86_REG_RDX)], eligible=eligible))

    machine.watch((0x3742C0, 0x3742C5), observe)
    return dict(native_markers=markers)


def compare_decision(run, exports, callee_converts, split, backedges, *, nested_calls=0):
    decisions = run['compiler']['decisions']
    loops = decisions['false_dependency']
    assert decisions['inlined_sites'] == 0 and loops['natural_loops'] == 1
    evaluated, edits = run['native_evaluations'], run['native_edits']
    if backedges == 9_999:
        assert not loops['admitted_loops'] and not run['native_markers'] and not evaluated and not edits
        return
    region, = loops['admitted_loops']
    assert (region['rva'], region['blocks'], region['backedges']) == (exports['driver'], 1+int(split), backedges)
    callee, = region['callees']
    assert (callee['rva'], callee['entry'], callee['nested_calls']) == (exports['kernel'], 0, nested_calls)
    locations = region['instruction_blocks']
    prediction = region['scalar']
    marker, = run['native_markers']
    predicted = prediction['chain_marker']
    assert marker == dict(block=locations[predicted['block']], eligible=[locations[i] for i in predicted['eligible']],
                          accepted=predicted['accepted'])
    if not split:
        assert marker['block'][0] == exports['kernel'] and not marker['accepted']
        assert prediction['chain_collection'] == 'stopped' and not evaluated and not edits
        return
    assert marker['block'][0] == exports['driver'] and marker['accepted']
    trial, = prediction['trials']
    for path, native in zip((prediction['baseline_path'], trial['path']), evaluated, strict=True):
        assert native['registers'] == prediction['carried_registers']
        assert native['path'] == [[*locations[b], i] for b, i in path]
    assert len(prediction['baseline_path']) == 2 and not trial['path'] and trial['installed']
    owner = exports['kernel' if callee_converts else 'driver']
    assert evaluated[0]['path'][1][0] == owner and evaluated[0]['path'][0][0] != owner
    assert edits == {'merge_operand': 1, 'lane_restore': 1}


def case(image, cc, root, tool, callee_converts, split):
    module, raw, section, exports = scalar.compile_fixture(root, cc, False, False, fixture=FIXTURE,
                    definitions=(f'-DCALLEE_CONVERT={int(callee_converts)}', f'-DSPLIT_CALL={int(split)}'))
    text = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
    decoded = independent_decode(text, section.VirtualAddress)
    controls = {}
    for backedges in (9_999, 10_000):
        inputs = [(50 if i == 0 and backedges == 9_999 else 51, i+1) for i in range(200)]
        wire, trace = scalar.trace_calls(module, raw, section, exports, inputs)
        callee_entries = sum(n for n, _ in inputs)
        assert sorted(n for _, _, n, _ in trace['branches']) == [backedges, *([callee_entries] * (2+int(split)))]
        assert sum(n for _, target, n, _ in trace['branches'] if target == exports['kernel']) == callee_entries
        runs = []
        for loaded in z.BASES:
            with TemporaryDirectory(dir=root) as folder:
                run = scalar.compile_profile(image, module, raw, section, exports, wire, decoded, loaded, tool, Path(folder),
                                             double=False, invariant=False, inspect=observe_provenance,
                                             execute=partial(check_hardware, callee_converts=callee_converts))
                compare_decision(run, exports, callee_converts, split, backedges)
                runs.append(run)
            gc.collect()
        assert runs[0] == runs[1]
        controls[backedges] = dict(trace=trace, **runs[0])
    changed = controls[9_999]['compiler']['linked_sha256'] != controls[10_000]['compiler']['linked_sha256']
    assert changed == split and controls[9_999]['hardware']['state_sha256'] == controls[10_000]['hardware']['state_sha256']
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    source_rows = []
    for row in decoder.disasm(text[exports['driver']-section.VirtualAddress:], exports['driver']):
        target = '' if row.group(CS_GRP_CALL) or row.group(CS_GRP_JUMP) else row.op_str
        source_rows.append((row.mnemonic, target))
        if row.id == X86_INS_RET:
            break
    return dict(source_sha256=z.sha(raw), source_text_sha256=z.sha(text), exports=exports, controls=controls), source_rows


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    orientations = {}
    with TemporaryDirectory() as directory:
        root = Path(directory)
        tool = build_encoder(root)
        for owner in ('driver', 'kernel'):
            compact, first = case(image, cc, root, tool, owner == 'kernel', False)
            split, second = case(image, cc, root, tool, owner == 'kernel', True)
            assert second.count(('jmp', '')) == 1 and first == [row for row in second if row != ('jmp', '')]
            assert compact['controls'][10_000]['hardware']['state_sha256'] == split['controls'][10_000]['hardware']['state_sha256']
            orientations[owner] = dict(single_block=compact, separate_latch=split)
    return dict(dll_sha256=z.REFERENCE_SHA256, load_addresses=z.BASES, conversion_owner=orientations)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
