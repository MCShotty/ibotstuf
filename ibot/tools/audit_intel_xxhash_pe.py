"""Compare Intel's default compiler on upstream xxHash and execute the translated Windows hash functions."""

import argparse
from collections import Counter
import ctypes
import gc
from hashlib import sha256, sha512
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.branch_profile_writer import write_file_hash_profile
from . import audit_intel_zlib_compilation as z
from .audit_intel_inline_policy_pe import FixtureText
from .audit_intel_profiled_table_addressing import BASES
from .audit_intel_speculative_filter_pe import integer_call_values, trace_integer_calls
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_pe_pipeline import compare_entry
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build
from .zlib_workload import BranchTrace


UPSTREAM = 'https://raw.githubusercontent.com/Cyan4973/xxHash/v0.8.3/xxhash.h'
HEADER_HASH = '17973c0dc49d9854ca26caa191f0e12f7a424b68858d9a78de3860d959d85e4b'
MODULE = 'xxhash-pe.dll'
DRIVER = Path(__file__).with_name('fixtures') / 'xxhash_driver.c'
PAYLOAD = b'0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+-' * 5
BOUNDARIES = (0, 1, 3, 4, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255)
PROFILES = {
    'short': (BOUNDARIES[:7], (0, 1, 2)),
    'long': (BOUNDARIES[-7:], (0, 1, 2)),
    'mixed': (BOUNDARIES, (0, 1, 2)),
    'xxh32_only': (BOUNDARIES, (0,)),
    'xxh64_only': (BOUNDARIES, (1, 2)),
}


class HashOracle:
    def __init__(self):
        self.lib = ctypes.CDLL('libxxhash.so.0')
        assert self.lib.XXH_versionNumber() == 803
        for name, word_type in (('XXH32', ctypes.c_uint32), ('XXH64', ctypes.c_uint64)):
            fn = getattr(self.lib, name)
            fn.argtypes = (ctypes.c_char_p, ctypes.c_size_t, word_type)
            fn.restype = word_type
        assert self.lib.XXH32(b'', 0, 0) == 0x02cc5d05
        assert self.lib.XXH64(b'', 0, 0) == 0xef46db3751d8e999

    def __call__(self, request):
        size, start, mode, seed = request & 255, (request >> 8) & 7, (request >> 11) & 3, request >> 13
        if mode == 0:
            return self.lib.XXH32(PAYLOAD[start:], size, seed)
        value = self.lib.XXH64(PAYLOAD[start:], size, seed)
        return (value >> (32 if mode == 2 else 0)) & 0xffffffff


def request_word(length, offset, mode, seed):
    return length | (offset << 8) | (mode << 11) | (seed << 13)


def compile_library(folder, header, cc):
    source = header.read_bytes()
    assert sha256(source).hexdigest() == HEADER_HASH
    (folder/'xxhash.h').write_bytes(source)
    # Compile the upstream one-shot APIs and the workload in separate translation units.
    options = [cc, '-O2', '-fno-ident']
    subprocess.run([*options, '-DXXH_NO_STREAM', '-DXXH_NO_XXH3', '-DXXH_IMPLEMENTATION',
                    '-x', 'c', '-c', 'xxhash.h', '-o', 'xxhash.o'], cwd=folder, check=True)
    subprocess.run([*options, '-I', folder, '-c', DRIVER, '-o', 'driver.o'], cwd=folder, check=True)
    subprocess.run([cc, '-shared', '-nostdlib', f'-Wl,--entry,driver,--image-base,{BASES[0]:#x}',
                    '-Wl,--no-insert-timestamp,--strip-all,--export-all-symbols', 'xxhash.o', 'driver.o', '-o', MODULE],
                   cwd=folder, check=True)
    raw = (folder/MODULE).read_bytes()
    module = pefile.PE(data=raw)
    section, = (s for s in module.sections if s.IMAGE_SCN_MEM_EXECUTE)
    exports = {e.name.decode(): e.address for e in module.DIRECTORY_ENTRY_EXPORT.symbols}
    assert module.OPTIONAL_HEADER.AddressOfEntryPoint == exports['driver']
    return module, raw, section, exports


def measure(folder, raw, mapped, entry, lengths, modes, oracle):
    requests = [request_word(lengths[(i // len(modes)) % len(lengths)], (5*i+3) & 7, modes[i % len(modes)],
                             (12377*i) & 0x7ffff) for i in range(192)]
    observations = trace_integer_calls(folder, mapped, [(entry, q) for q in requests], fixture_base=BASES[0])
    trace, text = BranchTrace(0), FixtureText(0, mapped)
    sizes = {}
    for q, (value, path) in zip(requests, observations, strict=True):
        assert value == oracle(q)
        for pc in path:
            if pc not in sizes:
                sizes[pc] = next(trace.decode.disasm(mapped[pc:pc+15], pc)).size
            trace.observe(text, pc, sizes[pc])
        trace.leave()
    branches = [(a, b, n, 0) for (a, b), n in sorted(trace.branches.items())]
    intervals = [(a, b, n) for (a, b), n in sorted(trace.intervals.items())]
    wire = write_file_hash_profile(MODULE, sha512(raw).digest(), branches, intervals)
    return wire, dict(calls=len(requests), lengths=lengths, modes=modes, instructions=trace.visits,
                      distinct_instructions=len(sizes), branch_rows=len(branches), interval_rows=len(intervals),
                      branch_misses=0, profile_sha256=z.sha(wire))


def execute(folder, image, base, driver, exports, ranges, output, corpus, expected, oracle):
    values = integer_call_values(folder, image, ((driver, q) for q in corpus), fixture_base=base)
    assert values == expected
    requests = [request_word(length, (i*3) & 7, mode, (i+1)*513) for mode in range(3) for i, length in enumerate(BOUNDARIES)]
    observed = trace_integer_calls(folder, image, [(driver, q) for q in requests], fixture_base=base)
    visits = {name: Counter() for name in ('XXH32', 'XXH64')}
    cold = ranges.get(exports['driver'], (None, None))[1]
    cold_lengths = {'xxh32': [], 'xxh64_low': [], 'xxh64_high': []}
    digest = sha256()
    for q, (value, path) in zip(requests, observed, strict=True):
        assert value == oracle(q)
        mode = (q >> 11) & 3
        name = 'XXH32' if mode == 0 else 'XXH64'
        if cold and any(cold[0] <= pc-output < cold[1] for pc in path):
            cold_lengths[('xxh32', 'xxh64_low', 'xxh64_high')[mode]].append(q & 255)
        rva = exports[name]
        at_source = path.count(rva)
        at_compiled = path.count(output + ranges[rva][0][0]) if rva in ranges else 0
        assert at_source == int(rva not in ranges) and at_compiled <= 1 and not (at_source and at_compiled)
        if not (at_source or at_compiled):
            driver_ranges = [span for span in ranges[exports['driver']] if span is not None]
            assert all(any(lo <= pc-output < hi for lo, hi in driver_ranges) for pc in path)
        visits[name]['source'] += at_source
        visits[name]['translated_entry'] += at_compiled
        visits[name]['inlined_in_driver'] += 1 - at_source - at_compiled
        digest.update(struct.pack(f'<III{len(path)}I', q, value, len(path), *path))
    return dict(result_calls=len(values), result_sha256=z.sha(struct.pack(f'<{len(values)}I', *values)),
                traced_calls=len(requests), entry_visits=visits, driver_cold_lengths=cold_lengths, paths_sha256=digest.hexdigest())


def audit(dll, header, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    oracle = HashOracle()
    seeds = (0, 1, 0x12345, 0x7ffff)
    corpus = [request_word(n, offset, mode, seed) for n in range(256) for offset in range(8)
              for mode in range(3) for seed in seeds]
    expected = tuple(map(oracle, corpus))
    results = {}
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        tool = build_encoder(folder)
        module, raw, section, exports = compile_library(folder, header, cc)
        decoded = z.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
        mapped = {base: pefile.PE(data=raw).get_memory_mapped_image(ImageBase=base) for base in BASES}
        source_runs = [execute(folder, mapped[base], base, exports['driver'], exports, {}, 0, corpus, expected, oracle)
                       for base in BASES]
        assert source_runs[0] == source_runs[1]
        for name, (lengths, modes) in PROFILES.items():
            wire, measured = measure(folder, raw, mapped[BASES[0]], exports['driver'], lengths, modes, oracle)
            placements = []
            for base in BASES:
                source = build(module, section, decoded, wire, tool, base)
                machine, discovery, _ = z.initialize_compiler(vendor, module, raw, section, wire, decoded, base, filename=MODULE)
                compare_entry(source, InlineGraph(machine, vendor), module, base)
                assert source.evidence['selected'] == discovery['filters']['frequency_retained']
                prediction = predict(source, tool)
                blocks, forms, order, _, _ = prediction
                output = machine.output - base
                built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, base, output)
                report = verify_native_prediction(machine, vendor, module, section, prediction, built, ranges)
                assert len(report['stages']) == 14
                driver = output + ranges[exports['driver']][0][0]
                cpu = execute(folder, mapped[base].ljust(output, b'\0') + built[-1], base, driver, exports, ranges,
                              output, corpus, expected, oracle)
                compiled = [f for f in ('XXH32', 'XXH64', 'driver') if exports[f] in ranges]
                expected_functions = {'XXH32' if mode == 0 else 'XXH64' for mode in modes}
                assert set(compiled) == expected_functions | {'driver'}
                spans = {f: ranges[exports[f]] for f in compiled}
                placements.append(dict(selected=compiled, function_ranges=spans, intake=source.evidence,
                                       linked_bytes=len(built[-1]), cpu=cpu, **report))
                gc.collect()
            assert placements[0] == placements[1]
            results[name] = dict(measured=measured, **placements[0])
    short, mixed = results['short'], results['mixed']
    pairs = list(zip(short['stages'], mixed['stages'], strict=True))
    layout_change = next(a['name'] for a, b in pairs if a['shape']['layout_and_opcodes_sha256'] != b['shape']['layout_and_opcodes_sha256'])
    count_change = next(a['name'] for a, b in pairs if a['shape']['mc_instructions'] != b['shape']['mc_instructions'])
    assert (layout_change, count_change) == ('ReorderBasicBlocks', 'SplitFunctions')
    assert results['long']['linked_sha256'] == mixed['linked_sha256']
    for mode, threshold in (('xxh32', 16), ('xxh64_low', 32), ('xxh64_high', 32)):
        assert short['cpu']['driver_cold_lengths'][mode] == [n for n in BOUNDARIES if n >= threshold]
        for name in ('xxh32_only', 'xxh64_only'):
            trained = (name == 'xxh32_only') == (mode == 'xxh32')
            assert results[name]['cpu']['driver_cold_lengths'][mode] == ([] if trained else list(BOUNDARIES))
    return dict(dll_sha256=z.REFERENCE_SHA256, module_sha256=z.sha(raw), upstream=UPSTREAM, header_sha256=HEADER_HASH,
                mingw_version=subprocess.check_output([cc, '-dumpfullversion'], text=True).strip(), placements=BASES,
                application_entry_rvas={f: exports[f] for f in ('XXH32', 'XXH64', 'driver')},
                corpus=dict(lengths=[0, 255], offsets=list(range(8)), seeds=seeds, modes=['xxh32', 'xxh64_low', 'xxh64_high']),
                source_cpu=source_runs[0], profiles=results, short_vs_mixed=dict(first_layout_difference=layout_change,
                                                                                first_instruction_count_difference=count_change),
                scope='The Windows PE contains the upstream one-shot XXH32 and XXH64 implementation plus a workload driver. '
                      'Training, verification and path tracing ran on x86-64 hardware. The oracle was the native Linux '
                      'xxHash 0.8.3 library. Training retained measured edge counts and supplied zero branch misses. '
                      'The Intel compiler ran with modeled Windows services.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--header', type=Path, required=True)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.header, args.cc), indent=2, sort_keys=True) + '\n')
