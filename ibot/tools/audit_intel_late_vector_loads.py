"""Compare the original late vectorizer's packed memory operands, addresses and numerical results."""

import argparse
from collections import Counter
from dataclasses import dataclass
import gc
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_REG
import pefile

from . import audit_intel_zlib_compilation as z
from .audit_intel_inline_policy_pe import compile_numerical_dll
from .audit_intel_late_vector_siblings import collect_profile
from .audit_intel_late_vector_stores import FIXTURE, MODULE, compile_and_compare
from .audit_intel_profiled_table_addressing import BASES
from .audit_intel_speculative_filter_pe import trace_integer_calls
from .llvm19_mc import build_encoder


@dataclass(frozen=True)
class Case:
    name: str
    mode: str
    bits: int = 256
    scale: int = 1
    displacement: int = 0
    separate_result: bool = False
    lea_stride: bool = False


CASES = (
    Case('disabled', 'disabled'),
    Case('split_tied', 'split'),
    Case('split_separate_result', 'split', separate_result=True),
    Case('split_positive_displacement', 'split', displacement=12),
    Case('split_scaled_negative_displacement', 'split', scale=4, displacement=-12),
    Case('direct_scaled_stride', 'direct', scale=2, displacement=12),
    Case('direct_unscaled_stride', 'direct', bits=128, scale=4, displacement=-12),
    Case('unrecognized_stride', 'rejected_first', displacement=12, lea_stride=True),
)


def input_starts(case, mode, trip):
    widened = mode in ('direct', 'split')
    step = 32 if widened else 16
    index = (trip % 3) * step
    displacement = case.displacement * (2 if widened else 1)
    first = 32 + (index * case.scale + displacement) // 4
    return index, [first, first + 4] if mode == 'split' else [first]


def expected_words(case, mode):
    # All additions are exact in units of 1/128. The source window starts at word 32.
    original_lanes = case.bits // 32
    store_lanes = original_lanes * (2 if mode in ('direct', 'split') else 1)
    acc = [0] * store_lanes
    output = [0] * 32
    for trip in range(12):
        index, starts = input_starts(case, mode, trip)
        lanes = original_lanes if mode == 'split' else store_lanes
        assert min(starts) >= 0 and max(starts) + lanes <= 128
        low = [acc[j] + 128 + starts[0] + j for j in range(lanes)]
        if mode == 'split':
            high_input = acc if case.separate_result else low
            high = [high_input[j] + 128 + starts[1] + j for j in range(lanes)]
            acc = low + high
        else:
            acc = low
        start = index // 4
        assert start + len(acc) <= len(output)
        output[start:start+len(acc)] = acc
    return output


def float_bits(units):
    return struct.unpack('<I', struct.pack('<f', units / 128))[0]


def observe_cpu(folder, image, entry, base, data_start, case, mode):
    address_data = struct.pack('<128I', *(0x3f800000 + (i << 16) for i in range(128)))
    assert image[data_start:data_start+len(address_data)] == address_data
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    calls = [(entry, n) for n in range(64)]
    observations = trace_integer_calls(folder, image, calls, fixture_base=base, load_registers=True)
    decoded, routes, packed_words = {}, {}, []
    digest = sha256()
    words = expected_words(case, mode)
    widened = mode in ('split', 'direct')
    store_width = case.bits * (2 if widened else 1)
    load_width = case.bits * (2 if mode == 'direct' else 1)
    prefix = {128: 'xmm', 256: 'ymm', 512: 'zmm'}
    result_index = 2 if case.separate_result else 0
    displacement = case.displacement * (2 if widened else 1)
    load_shapes = [(prefix[load_width] + str(result_index), prefix[load_width] + '0', displacement)]
    if mode == 'split':
        load_shapes.append(('ymm16', 'ymm0', displacement + 16))
    for n, (answer, path, registers) in enumerate(observations):
        for pc in set(path) - decoded.keys():
            decoded[pc] = next(decoder.disasm(image[pc:pc+15], pc))
        input_words, store_offsets, joins, copies = [], [], [], []
        counts = Counter()
        for pc, (r10, rdx) in zip(path, registers, strict=True):
            ins = decoded[pc]
            ops = ins.operands
            reg = ins.reg_name
            if ins.mnemonic == 'vaddps':
                dest, src, address = ops
                assert address.type == X86_OP_MEM and address.size * 8 == load_width
                mem = address.mem
                assert (reg(mem.base), reg(mem.index), mem.scale) == ('r10', 'rdx', case.scale)
                expected_shape = load_shapes[len(input_words) % len(load_shapes)]
                assert (reg(dest.reg), reg(src.reg), mem.disp) == expected_shape
                assert r10 == base + data_start + 128
                offset = r10 + rdx * mem.scale + mem.disp - base - data_start
                assert offset % 4 == 0
                input_words.append(offset // 4)
            elif ins.mnemonic == 'vmovups' and ops[0].type == X86_OP_MEM and ops[0].mem.index:
                mem = ops[0].mem
                assert (reg(mem.base), reg(mem.index), mem.scale, mem.disp) == ('rsp', 'rdx', 1, 0)
                assert ops[0].size * 8 == store_width and reg(ops[1].reg) == prefix[store_width] + '0'
                store_offsets.append(rdx)
            elif ins.mnemonic == 'vmovups' and all(op.type == X86_OP_REG for op in ops):
                copies.append((reg(ops[0].reg), reg(ops[1].reg)))
            elif ins.mnemonic.startswith('vinsert'):
                if reg(ops[2].reg) == 'ymm16':
                    joins.append((reg(ops[0].reg), reg(ops[1].reg), ops[3].imm))
                else:
                    counts['upper_lane_setup'] += 1
            elif ins.mnemonic == 'vaddss':
                counts['scalar_adds'] += 1
        packed = bool(n & 1)
        if packed:
            starts = [input_starts(case, mode, trip) for trip in range(12)]
            assert input_words == [word for _, reads in starts for word in reads]
            assert store_offsets == [index for index, _ in starts]
            join_reg = 'zmm' + str(result_index)
            assert joins == ([(join_reg, join_reg, 1)] * 12 if mode == 'split' else [])
            assert copies == ([(prefix[store_width] + '0', prefix[store_width] + '2')] * 12 if case.separate_result else [])
            assert not counts['scalar_adds']
            value, = struct.unpack('<f', struct.pack('<I', answer ^ 53))
            packed_words.append(int(value * 128))
        else:
            assert counts['scalar_adds'] == 12 and not any((input_words, store_offsets, copies, joins))
        assert answer == (float_bits(words[n >> 1] if packed else 0) ^ 53), (case, mode, n, answer, words)
        route = dict(input_word_indices=input_words, store_byte_offsets=store_offsets, split_joins=len(joins),
                     result_copies=len(copies), **counts)
        assert routes.setdefault('packed' if packed else 'scalar', route) == route
        digest.update(struct.pack(f'<III{len(path)}I', n, answer, len(path), *path))
    return dict(calls=len(calls), routes=routes, packed_readback_in_128ths=packed_words, paths_sha256=digest.hexdigest(),
                load_bits=load_width, store_bits=store_width, load_operands=load_shapes)


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    results, profiles = {}, {}
    with TemporaryDirectory() as temporary:
        folder = Path(temporary)
        tool = build_encoder(folder)
        for case in CASES:
            flags = (f'-DSOURCE_BITS={case.bits}', f'-DPACKED_LOAD_SCALE={case.scale}',
                     f'-DPACKED_LOAD_OFFSET={case.displacement}', f'-DSEPARATE_RESULT={int(case.separate_result)}',
                     f'-DSTRIDE_VIA_LEA={int(case.lea_stride)}')
            bundle = compile_numerical_dll(folder, cc, MODULE, FIXTURE, '', preferred_base=BASES[0], flags=flags)
            module, raw, _, exports = bundle
            data_section, = (section for section in module.sections if section.Name.rstrip(b'\0') == b'.rdata')
            data_start = data_section.VirtualAddress
            module_hash = z.sha(raw)
            if module_hash not in profiles:
                words = expected_words(case, 'source')
                inputs = [2 * (i % 32) + 1 for i in range(3000)]
                profiles[module_hash] = collect_profile(folder, raw, exports['driver'], len(inputs), len(inputs),
                                                        lambda n: float_bits(words[n >> 1]) ^ 53, module_name=MODULE, inputs=inputs)
            wire, measured = profiles[module_hash]
            expected = {'disabled': 'unchanged', 'rejected_first': 'rejected_first'}.get(case.mode, 'complete')
            comparisons = []
            for base in BASES:
                report, source, linked = compile_and_compare(vendor, bundle, tool, wire, base, case.mode != 'disabled', expected)
                original = observe_cpu(folder, *source, base, data_start, case, 'source')
                emitted = observe_cpu(folder, *linked, base, data_start, case, case.mode)
                pairs = report['predicted_pairs']
                upper = pairs[0]['widening'].get('upper_lane_instructions', 0) if pairs else 0
                assert all(row.get('upper_lane_setup', 0) == upper for row in emitted['routes'].values())
                comparisons.append(dict(report, source_cpu=original, linked_cpu=emitted))
                gc.collect()
            assert comparisons[0] == comparisons[1]
            results[case.name] = dict(mode=case.mode, address_scale=case.scale, original_displacement=case.displacement,
                                      source_bits=case.bits, module_sha256=module_hash, input_rva=data_start,
                                      measured=measured, **comparisons[0])
    return dict(dll_sha256=z.REFERENCE_SHA256, placements=BASES, scenarios=results,
                scope='Original compiler with modeled Windows services. The hardware check records R10 and RDX at each '
                      'packed memory add and RDX at each indexed store in the source and linked x86-64 PE functions. '
                      'Both routes query all 32 output words. For the rejected block the diagnostic text formatter is omitted.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, sort_keys=True) + '\n')
