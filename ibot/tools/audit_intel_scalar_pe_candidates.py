"""Check which scalar merge Intel trials on a winning instruction cycle from a measured Windows PE."""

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

import pefile

from . import audit_intel_scalar_pe_dependency as scalar
from . import audit_intel_zlib_compilation as z
from .audit_package_mono_module_discovery import independent_decode
from .llvm19_mc import build_encoder
from .scalar_loop_execution import INPUTS, entry_pair, matching_state, state_library


FIXTURE = Path(__file__).with_name('fixtures') / 'scalar_dependency_candidates.S'
# Instruction indices are relative to the first instruction in the loop body.
PATHS = {
    'integer_input': ([3, 2, 1, 0], []),
    'integer_and_merge': ([3, 2, 1, 0], [(2, [3, 2, 1, 0], 3)]),
    'parallel_cycles': ([3, 1], [(1, [2, 0], 3)]),
    'crossed_cycles': ([3, 0, 2, 1], [(0, [], 2)]),
}


def scalar_result(integer, merge):
    return struct.pack('<f', integer) + merge[4:16] + bytes(16)


def expected_vectors(data, integer, iterations, *, integer_feedback, invariant, crossed):
    regs = [data[i:i+32] for i in range(0, 512, 32)]
    number = integer & 3
    regs[2] = scalar_result(number, data[:16])
    regs[3] = data[16:32] + bytes(16)
    value = number
    for _ in range(iterations):
        if integer_feedback:
            number = value & 3
            regs[1] = scalar_result(number, regs[3] if invariant else regs[2])
            value = number * number
            regs[2] = scalar_result(value, regs[1])
        else:
            regs[1] = scalar_result(number, regs[2])
            regs[4] = scalar_result(number, regs[3])
            value = number * number
            regs[2] = scalar_result(value, regs[4] if crossed else regs[1])
            regs[3] = scalar_result(value, regs[1] if crossed else regs[4])
    return b''.join(regs), int.from_bytes(regs[2][:4], 'little')


def check_hardware(directory, text, source_offsets, linked, linked_offsets, **shape):
    handle = state_library(directory, text, source_offsets, linked, linked_offsets)
    digest = hashlib.sha256()
    calls = total_iterations = 0
    for entry in ('driver', 'kernel'):
        pair = entry_pair(handle, entry)
        for seed, integer, iterations, rounding in product(range(2), INPUTS, (1, 2, 51), range(4)):
            data = hashlib.shake_256(bytes([seed])).digest(512)
            mxcsr = 0x1f80 | (rounding << 13) | seed
            state = data + struct.pack('<QII', iterations, integer & 0xffffffff, mxcsr)
            output = matching_state(pair, state, 548, (entry, seed, integer, iterations, rounding))
            expected, bits = expected_vectors(data, integer, iterations, **shape)
            rax, counter, balance, flags, status = struct.unpack_from('<4QI', output, 512)
            assert (rax, counter, balance, status) == (bits, 0, 0, mxcsr) and output[:512] == expected
            if entry == 'kernel':
                assert flags == 0x44
            digest.update(output[:536] + output[544:])
            calls += 1
            total_iterations += iterations
    return dict(compared_entry_calls=calls, loop_iterations=total_iterations, vector_bits_per_call=4096, rounding_modes=4,
                state_sha256=digest.hexdigest())


def check_candidates(run, name, owner, backedges):
    choices = run['compiler']['decisions']
    loops = choices['false_dependency']
    assert choices['inlined_sites'] == 1 and loops['natural_loops'] == 2
    native, edits = run['native_evaluations'], run['native_edits']
    if backedges == 9_999:
        assert not loops['admitted_loops'] and not native and not edits
        return
    region, = loops['admitted_loops']
    assert (region['rva'], region['backedges'], region['blocks']) == (owner, backedges, 1)
    chosen = region['scalar']
    baseline, trials = PATHS[name]
    assert chosen['baseline_path'] == baseline
    assert chosen['trials'] == [dict(row=row, path=path, installed=True, restore_before=index) for row, path, index in trials]
    expected_scores = [('baseline', baseline)] + [('trial', path) for _, path, _ in trials]
    for (stage, path), actual in zip(expected_scores, native, strict=True):
        assert actual['stage'] == stage and actual['registers'] == chosen['carried_registers']
        assert actual['path'] == [[owner, 2, index] for index in path]
    assert edits == (dict(merge_operand=1, lane_restore=1) if trials else {})


def case(image, cc, root, tool, name):
    integer_feedback = name in ('integer_input', 'integer_and_merge')
    shape = dict(integer_feedback=integer_feedback, invariant=name == 'integer_input', crossed=name == 'crossed_cycles')
    definitions = (f'-DINTEGER_FEEDBACK={int(integer_feedback)}', f'-DCROSSED={int(shape["crossed"])}')
    module, raw, section, exports = scalar.compile_fixture(root, cc, False, shape['invariant'], fixture=FIXTURE,
                                                          definitions=definitions)
    text = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
    decoded = independent_decode(text, section.VirtualAddress)
    controls = {}
    for backedges in (9_999, 10_000):
        wire, trace = scalar.measure_profile(module, raw, section, exports, backedges)
        runs = []
        for loaded in z.BASES:
            with TemporaryDirectory(dir=root) as directory:
                run = scalar.compile_profile(image, module, raw, section, exports, wire, decoded, loaded, tool, Path(directory),
                                             double=False, invariant=shape['invariant'], execute=partial(check_hardware, **shape))
                check_candidates(run, name, exports['driver'], backedges)
                runs.append(run)
            gc.collect()
        assert runs[0] == runs[1]
        controls[backedges] = dict(trace=trace, **runs[0])
    low, high = controls.values()
    assert (low['compiler']['linked_sha256'] != high['compiler']['linked_sha256']) == bool(PATHS[name][1])
    assert low['hardware'] == high['hardware']
    return dict(source_sha256=z.sha(raw), source_text_sha256=z.sha(text), exports=exports, controls=controls), text


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    results, sections = {}, {}
    with TemporaryDirectory() as directory:
        root = Path(directory)
        tool = build_encoder(root)
        for name in PATHS:
            results[name], sections[name] = case(image, cc, root, tool, name)
    one, two = 'integer_input', 'integer_and_merge'
    differences = [i for i, (a, b) in enumerate(zip(sections[one], sections[two], strict=True)) if a != b]
    offset, = differences
    for count in (9_999, 10_000):
        left, right = results[one]['controls'][count]['trace'], results[two]['controls'][count]['trace']
        assert all(left[k] == right[k] for k in ('branches', 'intervals', 'instructions'))
    return dict(dll_sha256=z.REFERENCE_SHA256, load_addresses=z.BASES, integer_merge_changed_text_offset=offset, cases=results)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
