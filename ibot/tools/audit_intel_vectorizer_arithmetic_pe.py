"""Compare initialized read-loop arithmetic and live exit values on a measured Windows PE."""

import argparse
from collections import Counter
from functools import partial
import gc
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
import pefile

from ibot.reference.vector_lift_operands import llvm_lift_tables
from . import audit_intel_vectorizer_read_pe as read_pe
from .audit_intel_vector_read_allocation import target_registers
from .audit_intel_zlib_compilation import BASES, REFERENCE_SHA256, sha
from .audit_package_mono_module_discovery import independent_decode
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder, register_aliases
from .vector_read_paths import trace_fixture_calls
from .vector_read_profile import measure_source_profile


VARIANTS = (
    ('multiply', ('FIRST_READ_SQUARE',), ('multiply',), False),
    ('multiply_add', ('FIRST_READ_SQUARE', 'FIRST_READ_ADD_CONSUMER'), ('multiply', 'add'), False),
    ('last_product', ('FIRST_READ_SQUARE', 'FIRST_READ_LIVE_RESULT'), ('multiply',), True),
    ('add_subtract', ('FIRST_READ_SECOND=vsubss',), ('add', 'subtract'), False),
    ('add_divide', ('FIRST_READ_SECOND=vdivss',), ('add', 'divide'), False),
)
MNEMONICS = dict(multiply='vmul', add='vadd', subtract='vsub', divide='vdiv')
TRIPS = (0, 7, 8, 9, 16, 17)


def check_arithmetic_graph(trace, source, graph, headers, decisions, symbols, *, operations, live):
    compared = read_pe.check_graph(trace, source, graph, headers, decisions, symbols,
                                    expected_widened=(6,) if live else (4, 6))
    first = decisions[1]
    expected = (('memory_bases', 1), ('counter_uses', 1), ('loop_outputs', int(not live)))
    assert first['filters'] == (expected if live else (*expected, ('carried_phis', 0)))
    caller = symbols['read_both']
    original = trace.before['functions'][caller][-1]
    scalar_rows = tuple(trace.before['forms'][i][0] for i in original[4][-1])
    arithmetic = tuple(MNEMONICS[name].upper() + 'SSrr_Int' for name in operations)
    assert scalar_rows == ('VMOVSSrm', *arithmetic, 'ADD64ri8', 'CMP64rr', 'JCC_1')
    exit_rows = [trace.before['forms'][i][0] for i in original[5][-1]]
    assert ('VMOVSSmr' in exit_rows) == live
    observed = trace.after['functions'][caller][-1]
    packed = []
    packed_opcodes = {stem.upper() + 'PSYrr' for stem in MNEMONICS.values()}
    for block in observed[len(original):]:
        rows = [trace.after['forms'][i] for i in block[-1]]
        operation_rows = [row for row in rows if row[0] in packed_opcodes]
        if operation_rows:
            assert rows[0][0] == 'VMOVDQUYrm' and rows[1:1 + len(operation_rows)] == operation_rows
            packed.extend(operation_rows)
    expected_packed = tuple(MNEMONICS[name].upper() + 'PSYrr' for name in operations)
    assert tuple(row[0] for row in packed) == (() if live else expected_packed)
    compared['first_read'] = dict(filters=first['filters'], widened=first['widened'], packed_operations=packed,
                                  read_rva=caller + original[4][3], exit_rva=caller + original[5][3])
    return compared


def hardware_paths(directory, image, start, size, *, widened, operations, live):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    rows = list(decoder.disasm(image[start:start + size], start))
    assert sum(row.size for row in rows) == size
    forms = []
    for kind, suffix, reg in (('scalar', 'ss', 'xmm'), ('packed', 'ps', 'ymm')):
        for i, name in enumerate(operations):
            operands = f'{reg}{i + 1}, {reg}0, {reg}{i}'
            forms.append((f'{kind}_{name}', MNEMONICS[name] + suffix, operands, kind == 'scalar' or widened))
    forms.append(('last_product_store', 'vmovss', 'dword ptr [rdi], xmm1', live))
    slots = {}
    for name, opcode, operands, present in forms:
        matches = [row.address for row in rows if (row.mnemonic, row.op_str) == (opcode, operands)]
        assert len(matches) == int(present)
        if present:
            slots[name] = matches[0]
    paths = trace_fixture_calls(directory, image, start, [(n, n, n, 0) for n in TRIPS], check_last_square=live)
    cases = []
    for n, path in zip(TRIPS, paths, strict=True):
        visits = Counter(path)
        packed, scalar = divmod(n, 8) if widened and n > 8 else (0, n)
        expected = {f'{kind}_{name}': count for name in operations for kind, count in (('scalar', scalar), ('packed', packed))}
        expected['last_product_store'] = int(bool(n))
        observed = {name: visits[pc] for name, pc in slots.items()}
        assert observed == {name: expected[name] for name in slots}
        result = dict(trips=n, visits=observed)
        if live and n:
            # The runner compares the actual four bytes with the square of the last input.
            # Its first 17 input elements are the exact binary32 values i/32 for i=1..17.
            result['verified_last_product_binary32'] = struct.pack('>f', (n / 32) ** 2).hex()
        cases.append(result)
    return dict(instruction_rvas=slots, cases=cases)


def compare_variant(directory, cc, tool, vendor, target, defines, *, operations, live):
    module, raw, section, symbols, sizes = read_pe.compile_pe(directory, cc, defines=defines)
    text = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
    decoded = independent_decode(text, section.VirtualAddress)
    wire, _, _, measurements = measure_source_profile(directory, module, raw, read_pe.WORKLOAD,
                                                     filename=read_pe.MODULE,
                                                     trace_calls=partial(trace_fixture_calls, check_last_square=live))
    caller = symbols['read_both']
    source_bytes = module.get_memory_mapped_image()
    source_paths = hardware_paths(directory, source_bytes, caller, sizes[caller], widened=False, operations=operations, live=live)
    checker = partial(check_arithmetic_graph, operations=operations, live=live)
    results = []
    for base in BASES:
        source = read_pe.build(module, section, decoded, wire, tool, base)
        result, linked = read_pe.run_case(vendor, module, raw, section, symbols, wire, decoded, base, tool, source,
                                          target, True, check_vectorization=checker)
        offset = result['output_rva']
        begin, end = result['ranges'][caller][0]
        assert len(source_bytes) <= offset
        image = source_bytes.ljust(offset, b'\0') + linked
        result['linked_bytes'] = len(linked)
        result['linked_paths'] = hardware_paths(directory, image, offset + begin, end - begin,
                                                widened=not live, operations=operations, live=live)
        results.append((result, linked))
        gc.collect()
    assert results[0] == results[1]
    result = results[0][0]
    first = result['vectorization']['first_read']
    source_loop = module.get_data(first['read_rva'], first['exit_rva'] - first['read_rva'])
    assert source_loop
    return dict(pe_sha256=sha(raw), first_read_body_hex=source_loop.hex(), source_profile=measurements,
                source_paths=source_paths, comparison=result)


def audit(dll, cc):
    assert sha(dll.read_bytes()) == REFERENCE_SHA256
    require_avx_host()
    assert {'avx2', 'fma'} <= set(Path('/proc/cpuinfo').read_text().split())
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        tool = build_encoder(directory)
        target = target_registers(vendor, llvm_lift_tables(tool), register_aliases(tool))
        cases = {}
        for name, defines, operations, live in VARIANTS:
            work = directory / name
            work.mkdir()
            cases[name] = compare_variant(work, cc, tool, vendor, target, defines, operations=operations, live=live)
    assert cases['multiply']['first_read_body_hex'] == cases['last_product']['first_read_body_hex']
    return dict(dll_sha256=REFERENCE_SHA256, bases=BASES, setting={read_pe.SETTING: 1},
                filter_return_rvas={name: rva for rva, name in read_pe.FILTERS.items()}, cases=cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2) + '\n')


if __name__ == '__main__':
    main()
