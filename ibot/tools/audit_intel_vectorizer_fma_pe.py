"""Follow scalar fused multiply-adds through the forward vectorizer and read the resulting CPU lanes."""

import argparse
from collections import Counter
import ctypes
from functools import partial
import gc
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
import pefile

from ibot.reference.vector_lift_operands import llvm_lift_tables
from . import audit_intel_vectorizer_read_pe as read_pe
from .audit_intel_profiled_table_addressing import BASES
from .audit_intel_vector_float_arithmetic import arithmetic_inputs
from .audit_intel_vector_read_allocation import target_registers
from .audit_intel_zlib_compilation import REFERENCE_SHA256, sha
from .audit_package_mono_module_discovery import independent_decode
from .llvm19_mc import build_encoder, register_aliases
from .vector_read_paths import run_fixture_trace
from .vector_read_profile import measure_source_profile


TRIPS = (0, 1, 7, 8, 9, 15, 16, 17, 24, 33)


def binary32(value):
    return struct.unpack('<I', struct.pack('<f', value))[0]


def rounded_results(values, count, order, source, fmaf):
    fused, separate = [], []
    for i, x in enumerate(values[:count]):
        if source == 'indexed':
            coefficient = ctypes.c_float(x * values[i + 1]).value
        elif source in ('fixed', 'invariant'):
            coefficient = values[1]
        else:
            coefficient = x
        doubled = ctypes.c_float(2 * x).value
        a, b, c = (doubled, x, coefficient) if order == 213 else (x, coefficient, doubled)
        fused.append(binary32(fmaf(a, b, c)))
        separate.append(binary32(ctypes.c_float(a * b).value + c))
    return fused, separate


def check_execution(folder, image, start, size, base, *, order, source, widened, live, fmaf):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    code = list(decoder.disasm(image[start:start+size], start))
    assert sum(ins.size for ins in code) == size
    fma = f'vfmadd{order}'
    scalar, = (ins for ins in code if ins.mnemonic == fma + 'ss' and ins.reg_name(ins.operands[0].reg) == 'xmm1')
    packed = [ins for ins in code if ins.mnemonic == fma + 'ps' and ins.reg_name(ins.operands[0].reg) == 'ymm1']
    assert len(packed) == int(widened)
    broadcasts = [ins for ins in code if ins.mnemonic == 'vbroadcastss']
    assert len(broadcasts) == int(widened and source in ('fixed', 'invariant'))
    if broadcasts:
        wanted = 'ymm2, dword ptr [rsi + 4]' if source == 'fixed' else 'ymm5, xmm5'
        assert broadcasts[0].op_str == wanted
    packed_indexed = [ins for ins in code if ins.mnemonic == 'vmulps' and 'ptr [rsi + rax*4 + 4]' in ins.op_str]
    assert len(packed_indexed) == int(widened and source == 'indexed')
    live_stores = [ins for ins in code if (ins.mnemonic, ins.op_str) == ('vmovss', 'dword ptr [rdi], xmm1')]
    assert len(live_stores) == int(live)

    commands = []
    inputs = bytearray()
    for alignment in (0, 4):
        # Each argument supplies the complete 96-word input, including the displaced last read.
        values = (arithmetic_inputs(alignment) * 2)[:96]
        for n in TRIPS:
            work = max(4, n) if n else 0
            inputs.extend(struct.pack('<4I96f', work, n, n, alignment, *values))
            commands.append((alignment, n, *rounded_results(values, n, order, source, fmaf)))
    flags = ['-DCAPTURE_READ_ARITHMETIC', f'-DSCALAR_RESULT_NEXT={scalar.address+scalar.size}',
             f'-DPACKED_RESULT_NEXT={packed[0].address+packed[0].size if packed else 0}']
    if live:
        flags.append('-DCHECK_LAST_FMA')
    data = run_fixture_trace(folder, image, start, inputs, *flags, fixture_base=base)

    cursor, checked_words, witnesses = 0, 0, 0
    example, first_packed = None, None
    paths_digest, values_digest = sha256(), sha256()
    visits_by_count = {}
    for alignment, n, expected, separate in commands:
        path = []
        while True:
            pc, = struct.unpack_from('<I', data, cursor)
            cursor += 4
            if pc == 0xffffffff:
                break
            path.append(pc)
        assert path and path[0] == start
        paths_digest.update(struct.pack(f'<3I{len(path)}I', alignment, n, len(path), *path))
        visits = Counter(path)
        groups, tail = divmod(n, 8) if widened and n > 8 else (0, n)
        assert visits[scalar.address] == tail
        assert sum(visits[row.address] for row in packed) == groups
        assert sum(visits[row.address] for row in live_stores) == int(live and n > 0)
        broadcast_visits = sum(visits[row.address] for row in broadcasts)
        expected_broadcasts = groups if source == 'fixed' else int(bool(groups) and source == 'invariant')
        assert broadcast_visits == expected_broadcasts
        assert sum(visits[row.address] for row in packed_indexed) == (groups if source == 'indexed' else 0)
        counts = dict(scalar=tail, packed=groups, broadcasts=broadcast_visits)
        assert visits_by_count.setdefault(n, counts) == counts
        sample_count, = struct.unpack_from('<I', data, cursor)
        cursor += 4
        assert sample_count == groups + tail
        values = []
        for lanes in [8] * groups + [1] * tail:
            width, = struct.unpack_from('<I', data, cursor)
            assert width == lanes
            sample = struct.unpack_from(f'<{lanes}I', data, cursor + 4)
            cursor += 4 + 4 * lanes
            if lanes == 8 and first_packed is None:
                first_packed = [f'{word:08x}' for word in sample]
            values.extend(sample)
        assert values == expected, (order, source, alignment, n, values, expected)
        checked_words += n
        values_digest.update(struct.pack(f'<II{n}I', alignment, n, *values))
        for i, (actual, split) in enumerate(zip(values, separate, strict=True)):
            if actual != split:
                witnesses += 1
                if example is None or (groups and i < 8 * groups and example['instruction_lanes'] == 1):
                    example = dict(trips=n, alignment=alignment, input_index=i, instruction_lanes=8 if i < 8 * groups else 1,
                                   actual_fused=f'{actual:08x}', separate_multiply_add=f'{split:08x}')
    assert cursor == len(data) and witnesses and example['instruction_lanes'] == (8 if widened else 1)
    return dict(calls=len(commands), checked_words=checked_words, rounding_witnesses=witnesses, example=example,
                values_sha256=values_digest.hexdigest(), paths_sha256=paths_digest.hexdigest(),
                visits_by_trip_count=visits_by_count, first_packed_binary32=first_packed, scalar=scalar.op_str,
                packed=packed[0].op_str if packed else None, broadcasts=[ins.op_str for ins in broadcasts])


def audit(dll, cc):
    assert sha(dll.read_bytes()) == REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    fmaf = ctypes.CDLL('libm.so.6').fmaf
    fmaf.argtypes, fmaf.restype = (ctypes.c_float,) * 3, ctypes.c_float
    cases = [(order, source, True, False) for order in (213, 231) for source in ('register', 'indexed', 'fixed', 'invariant')]
    cases += [(213, 'fixed', False, False), (231, 'indexed', True, True)]
    results = {}
    with TemporaryDirectory() as temporary:
        folder = Path(temporary)
        tool = build_encoder(folder)
        target = target_registers(vendor, llvm_lift_tables(tool), register_aliases(tool))
        for order, source, enabled, live in cases:
            name = f'{order}_{source}' + ('_live' if live else '' if enabled else '_disabled')
            flags = [f'FIRST_READ_FMA=vfmadd{order}ss']
            if source != 'register':
                flags.append('FIRST_READ_' + source.upper())
            if live:
                flags.append('FIRST_READ_LIVE_RESULT')
            module, raw, section, symbols, sizes = read_pe.compile_pe(folder, cc, defines=flags)
            caller = symbols['read_both']
            decoded = independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
            wire, _, _, measured = measure_source_profile(folder, module, raw, read_pe.WORKLOAD, filename=read_pe.MODULE)
            checker = partial(read_pe.check_graph, expected_widened=(6,) if live else (4, 6))
            results_by_base = []
            for base in BASES:
                loaded = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=base)
                graph = read_pe.build(module, section, decoded, wire, tool, base)
                report, linked = read_pe.run_case(vendor, module, raw, section, symbols, wire, decoded, base, tool, graph,
                                                  target, enabled, check_vectorization=checker)
                run = partial(check_execution, folder, base=base, order=order, source=source, live=live, fmaf=fmaf)
                src = run(loaded, caller, sizes[caller], widened=False)
                begin, end = report['ranges'][caller][0]
                offset = report['output_rva']
                dst = run(loaded.ljust(offset, b'\0') + linked, offset + begin, end - begin, widened=enabled and not live)
                assert (src['values_sha256'], src['rounding_witnesses']) == (dst['values_sha256'], dst['rounding_witnesses'])
                passes = report['checked_passes']
                assert passes == 13 + enabled
                decisions = report['portable_decisions'].get('vectorization', [])
                if live:
                    assert decisions[1]['filters'][-1] == ('loop_outputs', 0)
                results_by_base.append(dict(checked_passes=passes, linked_bytes=len(linked), linked_sha256=report['linked_sha256'],
                                            symbolic_inputs_sha256=report['symbolic_inputs_sha256'], loop_decisions=decisions,
                                            source_cpu=src, linked_cpu=dst))
                gc.collect()
            assert results_by_base[0] == results_by_base[1]
            results[name] = dict(pe_sha256=sha(raw), measured=measured, enabled=enabled, live_result=live, **results_by_base[0])
    for order in (213, 231):
        assert results[f'{order}_fixed']['linked_cpu']['values_sha256'] == results[f'{order}_invariant']['linked_cpu']['values_sha256']
    for source in ('register', 'indexed', 'fixed', 'invariant'):
        assert results[f'213_{source}']['linked_cpu']['values_sha256'] != results[f'231_{source}']['linked_cpu']['values_sha256']
    return dict(dll_sha256=REFERENCE_SHA256, placements=BASES, cases=results,
                scope='The Intel DLL ran with modeled Windows services. The unchanged PE code and the linked code ran on '
                      'x86-64 hardware at both placements. The signal-frame samples read XMM1 or all eight YMM1 lanes '
                      'immediately after each observed FMA. Expected single-rounded values use libm fmaf.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, sort_keys=True) + '\n')
