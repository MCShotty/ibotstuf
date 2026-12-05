"""Exercise Windows application exception delivery through Intel's translated numerical frames under Wine."""

import argparse
from collections import Counter
from hashlib import sha512
from itertools import product
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_INS_CALL, X86_OP_IMM, X86_OP_REG, X86_REG_RSI
import pefile

from ibot.reference.branch_profile_writer import write_file_hash_profile
from . import audit_intel_zlib_compilation as compiler
from .audit_intel_inline_policy_pe import compile_numerical_dll, hardware_paths
from .audit_intel_profiled_call_image import directory_rows
from .audit_intel_profiled_table_addressing import BASES
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_image_writer import function_records
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build


FIXTURES = Path(__file__).with_name('fixtures')
MODULE = 'callback.dll'
HOST_BASES = (0x140000000, 0x160000000)
INPUTS = (0, 1, 2, 3, 42, 255, 0x12345678, 0xffffffef)
RECOVERY = 0x4a42c123
U32 = 0xffffffff


def numeric(n, bridge):
    argument = (2*n + 9 if n & 1 else n + 5) & U32
    value = 3*argument + 17 + (-n if n & 1 else argument)
    if bridge:
        value = (value + n + 13) ^ (5*n + 37)
    return value & U32, argument


def profile(folder, mapped, raw, entry, kind, base):
    inputs = [2*i + (i % 2 if kind == 'mixed' else int(kind == 'odd')) for i in range(200)]
    trace, _ = hardware_paths(folder, mapped, entry, inputs, lambda n: numeric(n, True)[0], fixture_base=base)
    edges = [(a, b, count, 0) for (a, b), count in sorted(trace.branches.items())]
    intervals = [(a, b, count) for (a, b), count in sorted(trace.intervals.items())]
    wire = write_file_hash_profile(MODULE, sha512(raw).digest(), edges, intervals)
    return wire, dict(training_calls=len(inputs), even_inputs=sum(n % 2 == 0 for n in inputs),
                      odd_inputs=sum(n % 2 == 1 for n in inputs), instructions=trace.visits,
                      branch_rows=edges, interval_rows=intervals, profile_sha256=compiler.sha(wire))


def translated_rows(linked, records, output):
    """Read the compiler's section-relative descriptors, including the cold record's embedded hot row."""
    rows, words = {}, {}
    for source, _, _, hot, hot_end, cold, cold_end, *_, hot_info, hot_limit, cold_info, cold_limit in records:
        for kind, begin, end, header, limit in (('hot', hot, hot_end, hot_info, hot_limit),
                                                ('cold', cold, cold_end, cold_info, cold_limit)):
            if begin == end:
                assert header == limit
                continue
            fields = struct.unpack_from('<3I', linked, header)
            assert fields == (begin, end, header + 12)
            if kind == 'cold':
                assert linked[header + 12:limit] == bytes((0x21, 0, 0, 0)) and limit == hot_info
            else:
                assert linked[header + 12] == 1
            rows[source, kind] = tuple(output + f for f in fields)
            for i, field in enumerate(fields):
                words[output + header + 4*i] = output + field
    return rows, words


def static_host(folder, cc, combined, words, rows, entries, base):
    """Link the fixed numerical bytes as ordinary executable text and enter their rows in the host .pdata."""
    (folder/'fixture.bin').write_bytes(combined)
    lines = ['.text', '.p2align 6', '.globl fixture_image', 'fixture_image:']
    cursor = 0
    for offset, target in sorted(words.items()):
        if offset > cursor:
            lines.append(f'.incbin "fixture.bin",{cursor},{offset - cursor}')
        lines.append(f'.rva fixture_image+{target}')
        cursor = offset + 4
    if cursor < len(combined):
        lines.append(f'.incbin "fixture.bin",{cursor},{len(combined) - cursor}')
    lines.append('.section .pdata,"dr"')
    for row in sorted(rows):
        lines.append('.rva ' + ','.join(f'fixture_image+{value}' for value in row))
    (folder/'fixture.S').write_text('\n'.join(lines) + '\n')
    (folder/'host.def').write_text('EXPORTS\nfixture_image DATA\n')
    (folder/'exception_ranges.h').write_text(''.join(f'#define {name} {value}\n' for name, value in entries.items()))
    host = folder/'delivery.exe'
    subprocess.run([cc, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-I', folder,
                    FIXTURES/'exception_delivery.c', FIXTURES/'exception_catcher.S', 'fixture.S', 'host.def',
                    f'-Wl,--no-insert-timestamp,--strip-all,--image-base,{base:#x}', '-o', host], cwd=folder, check=True)
    image = pefile.PE(str(host))
    symbol, = image.DIRECTORY_ENTRY_EXPORT.symbols
    assert symbol.name == b'fixture_image' and image.OPTIONAL_HEADER.ImageBase == base
    origin = symbol.address
    expected = bytearray(combined)
    for offset, target in words.items():
        struct.pack_into('<I', expected, offset, origin + target)
    assert image.get_data(origin, len(expected)) == expected
    directory = directory_rows(image)
    assert directory == sorted(directory)
    embedded = [tuple(v - origin for v in row) for row in directory if origin <= row[0] < origin + len(expected)]
    assert embedded == sorted(rows)
    return host, dict(fixture_rva=origin, directory_rows=len(directory), embedded_ranges=len(embedded),
                      rebased_section_words=len(words), pe_sha256=compiler.sha(host.read_bytes()))


def call_returns(image, row):
    decode = Cs(CS_ARCH_X86, CS_MODE_64)
    decode.detail = True
    begin, end, _ = row
    return {op.address + op.size: op.operands[0] for op in decode.disasm(image[begin:end], begin)
            if op.id == X86_INS_CALL}


def verify_delivery(stdout, base, profile_name, combined, source_rows, linked_rows, exports):
    lines = stdout.splitlines()
    label, address = lines[0].split()
    assert label == 'image_base' and int(address) == base
    expected_runs = product(range(4), INPUTS, range(3))
    invoke, bridge = exports['invoke'], exports['bridge']
    calls = {row: call_returns(combined, row) for row in (*source_rows.values(), *linked_rows.values())}
    cases, locations, catches = {}, {}, Counter()
    for (entry, n, phase), line in zip(expected_runs, lines[1:], strict=True):
        actual_entry, argument, actual_phase, result, callback, pc, *rest = map(int, line.split())
        assert (actual_entry, argument, actual_phase) == (entry, n, phase)
        nested, translated = entry >= 2, bool(entry & 1)
        expected, at_callback = numeric(n, nested)
        assert (result, callback) == (RECOVERY if phase == 1 else expected, at_callback)
        kind = ('cold' if profile_name != 'mixed' and bool(n & 1) != (profile_name == 'odd') else 'hot')
        row = linked_rows[invoke, kind] if translated else source_rows[invoke]
        recorded, parent_pc, parent_row = tuple(rest[:3]), rest[3], tuple(rest[4:])
        assert recorded == row and row[0] < pc < row[1]
        call = calls[row][pc]
        assert call.type == X86_OP_REG and call.reg == X86_REG_RSI
        if nested:
            outer = linked_rows[bridge, 'hot'] if translated else source_rows[bridge]
            direct = calls[outer][parent_pc]
            assert parent_row == outer and outer[0] < parent_pc < outer[1]
            assert direct.type == X86_OP_IMM and direct.imm == (linked_rows[invoke, 'hot'][0] if translated else invoke)
        else:
            assert (parent_pc, *parent_row) == (0, 0, 0, 0)
        location = ('translated_' + kind) if translated else 'source'
        case = (('nested' if nested else 'direct'), location, 'odd' if n & 1 else 'even')
        pair = (pc, parent_pc)
        assert locations.setdefault(case, pair) == pair
        counts = cases.setdefault(case, [0, 0, 0])
        counts[phase] += 1
        if phase == 1:
            catches[location] += 1
    return dict(calls=len(lines) - 1, exception_deliveries=dict(catches),
                normal_before=sum(c[0] for c in cases.values()), normal_after=sum(c[2] for c in cases.values()),
                cases=[dict(route=k[0], inner_frame=k[1], input=k[2], inner_return_rva=locations[k][0],
                            bridge_return_rva=locations[k][1], normal_raise_normal=cases[k]) for k in sorted(cases)],
                observations_sha256=compiler.sha(('\n'.join(lines[1:]) + '\n').encode('ascii')))


def audit(dll, cc, wine, folder):
    assert compiler.sha(dll.read_bytes()) == compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    tool = build_encoder(folder)
    module, raw, section, exports = compile_numerical_dll(folder, cc, MODULE, FIXTURES/'exception_callback.S', '',
                                                         preferred_base=BASES[0])
    decoded = compiler.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
    original = {row[0]: row for row in directory_rows(module)}
    assert set(original) == set(exports.values())
    results = {}
    for kind in ('mixed', 'even', 'odd'):
        placements, hosts = [], []
        for base, host_base in zip(BASES, HOST_BASES, strict=True):
            work = folder / f'{kind}-{base:x}'
            work.mkdir()
            mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=base)
            wire, measured = profile(work, mapped, raw, exports['driver'], kind, base)
            source = build(module, section, decoded, wire, tool, base)
            machine, _, _ = compiler.initialize_compiler(vendor, module, raw, section, wire, decoded, base, filename=MODULE)
            compare_entry(source, InlineGraph(machine, vendor), module, base)
            predicted = predict(source, tool)
            blocks, forms, order, _, _ = predicted
            assert set(order) == {exports[name] for name in ('driver', 'bridge', 'invoke')}
            output = machine.output - base
            built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, base, output)
            match = verify_native_prediction(machine, vendor, module, section, predicted, built, ranges)
            linked = built[-1]
            ranks = {rva: rank for rank, rva in enumerate(order)}
            records = function_records(machine, machine.output_metadata, len(linked), ranks)['rows']
            del machine
            translated, words = translated_rows(linked, records, output)
            combined = mapped.ljust(output, b'\0') + linked
            assert len(mapped) <= output
            cold_functions = {rva for rva, fragment in translated if fragment == 'cold'}
            assert cold_functions == ({exports['invoke']} if kind != 'mixed' else set())
            entries = dict(SOURCE_ENTRY=exports['invoke'], TRANSLATED_ENTRY=translated[exports['invoke'], 'hot'][0],
                           SOURCE_BRIDGE=exports['bridge'], TRANSLATED_BRIDGE=translated[exports['bridge'], 'hot'][0])
            host, file_info = static_host(work, cc, combined, words, (*original.values(), *translated.values()), entries, host_base)
            lines = subprocess.check_output([wine, host.name], cwd=work, env=dict(os.environ, WINEDEBUG='-all'),
                                            text=True, timeout=90)
            live = verify_delivery(lines, host_base, kind, combined, original, translated, exports)
            placements.append(dict(measurement=measured, output_rva=output, linked_bytes=len(linked), records=records,
                                   compiler=match, live_execution=live))
            hosts.append(dict(loaded_base=host_base, **file_info))
        assert placements[0] == placements[1]
        results[kind] = dict(**placements[0], hosts=hosts)
    return dict(dll_sha256=compiler.REFERENCE_SHA256, source_pe_sha256=compiler.sha(raw), exports=exports,
                source_directory=list(original.values()), compiler_placements=BASES, execution_inputs=INPUTS,
                mingw_version=subprocess.check_output([cc, '-dumpfullversion'], text=True).strip(),
                wine_version=subprocess.check_output([wine, '--version'], text=True).strip(), profiles=results,
                scope='Each static Windows test PE contains the source and independently rebuilt code. All default '
                      'passes, code, relocations and unwind bytes were compared with the pinned Intel compiler using '
                      'modeled Windows services. Wine on x86-64 delivered the application exception through plain hot '
                      'and chained cold frames to a caller with a C filter. Each placement was executed separately.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--wine', default=os.environ.get('IBOT_WINE64', shutil.which('wine64') or 'wine'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as scratch:
        result = audit(args.dll, args.cc, args.wine, Path(scratch))
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
