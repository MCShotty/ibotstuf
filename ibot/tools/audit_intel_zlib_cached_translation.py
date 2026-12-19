"""Compare cold and cache-hit Intel translations of Windows zlib under two measured workloads."""

import argparse
import gc
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.reference.discovery_cache import read_discovery_pairs, read_discovery_ranges
from . import audit_intel_cached_translation as cache
from . import audit_intel_zlib_compilation as z
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_symbolic_writer import COLD_WRITER
from .audit_package_mono_compiler_intake import DISPATCH_START, FRAME, binary_functions, instruction_shape
from .audit_package_mono_optimization_passes import run_passes
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder
from .mono_symbolic_image import rebuild_with_ranges
from .pe_profile_dispatch import predict
from .pe_profile_intake import build, build_from_cached_ranges
from .zlib_workload import (CHECKSUM_ORACLES, PROFILE_BASES, BranchTrace, ZlibMachine, checksum_cases,
                            decompression_outputs, execute_translated_exports, workload_inputs)


def decompression_profile(raw):
    trace = BranchTrace(PROFILE_BASES[0])
    guest = ZlibMachine(raw, PROFILE_BASES[0], trace=trace)
    outputs = list(decompression_outputs(guest))
    branches = [(s, d, n, 0) for (s, d), n in sorted(trace.branches.items())]
    intervals = [(s, d, n) for (s, d), n in sorted(trace.intervals.items())]
    wire = write_file_hash_profile(z.MODULE, hashlib.sha512(raw).digest(), branches, intervals)
    return wire, dict(cases=outputs, instructions=trace.visits, branch_rows=len(branches), range_rows=len(intervals))


def hardware_checksums(folder, raw, base, output, linked, exports, ranges, names):
    image = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=base)
    assert len(image) <= output
    (folder / 'zlib-image.bin').write_bytes(image.ljust(output, b'\0') + linked)
    # Link both implementations into an ordinary local executable at the PE placement used by Intel.
    assembly = ['.section .zlib_code,"ax",@progbits', 'zlib_image:', '.incbin "zlib-image.bin"',
                '.section .rodata', '.balign 8', '.globl checksum_entries', 'checksum_entries:']
    for name in names:
        original = exports[name]
        first, last = ranges[original][0]
        assert first < last
        assembly.append(f'.quad zlib_image+{original}, zlib_image+{output + first}')
    assembly.extend(('.globl checksum_count', 'checksum_count:', f'.long {len(names)}', '.section .note.GNU-stack,"",@progbits'))
    (folder / 'checksums.S').write_text('\n'.join(assembly) + '\n')
    runner = folder / 'checksums'
    harness = Path(__file__).with_name('fixtures') / 'check_zlib_checksums.c'
    subprocess.run(['cc', '-O2', '-no-pie', f'-Wl,--section-start,.zlib_code={base:#x}', '-o', runner,
                    'checksums.S', harness], cwd=folder, check=True)
    packet, count = bytearray(), 0
    for data in workload_inputs().values():
        for name, seed, size, expected in checksum_cases(data, names):
            packet.extend(struct.pack('<4I', names.index(name), seed, size, expected))
            packet.extend(data[:size])
            count += 1
    result = subprocess.run([runner], input=packet, stdout=subprocess.PIPE, check=True)
    assert int(result.stdout) == count
    return dict(source_and_translated_pairs=count, input_and_expected_results_sha256=z.sha(packet))


def compare_image(folder, vendor, inputs, wire, encoder, base, payload=None):
    module, raw, section, decoded, _ = inputs
    if payload is None:
        p = cache.prepare_cold(vendor, inputs, wire, base)
        source = build(module, section, decoded, wire, encoder, base)
        bounds = COLD_WRITER
    else:
        p = cache.prepare_warm(vendor, inputs, wire, base, payload)
        source = build_from_cached_ranges(module, section, decoded, wire, encoder, base, read_discovery_ranges(payload))
        bounds = cache.WARM_PASSES_RETURN, cache.WARM_WRITER_RETURN
    compare_entry(source, InlineGraph(p, vendor), module, base)
    prediction = predict(source, encoder)
    blocks, forms, order, _, _ = prediction
    output = p.output - base
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, encoder, base, output,
                                        exception_handling=False)
    context, = p.get(FRAME + 0x820, 'Q')
    first = instruction_shape(p, binary_functions(p, context))
    observed = run_passes(p, vendor, context, first, execute=lambda: p.run(DISPATCH_START, bounds[0]))
    verified = verify_native_prediction(p, vendor, module, section, prediction, built, ranges,
                                        observed_passes=observed, writer_bounds=bounds)
    if payload is None:
        payload = p.serialize(raw, compiler_pairs=True)
        assert tuple(sorted(read_discovery_pairs(payload))) == tuple(sorted(decoded[1]))
    assert tuple(sorted(source.functions)) == tuple(row.rva for row in read_discovery_ranges(payload) if row.function)

    module.parse_data_directories(directories=[0])
    exports = {entry.name.decode(): entry.address for entry in module.DIRECTORY_ENTRY_EXPORT.symbols if entry.name}
    names = tuple(name for name in CHECKSUM_ORACLES if exports[name] in ranges)
    assert exports['inflate'] in ranges
    cpu = hardware_checksums(folder, raw, base, output, built[-1], exports, ranges, names)
    guest = execute_translated_exports(raw, base, built[-1], output, ranges, checksum_exports=names, report_entries=True)
    assert cpu['source_and_translated_pairs'] == sum(guest['cases'][name] for name in names)
    return dict(functions=sorted(source.functions), input=source.evidence,
                stages=verified['stages'], function_order=order, symbolic_inputs_sha256=verified['symbolic_inputs_sha256'],
                writer=verified['writer'], linked_sha256=verified['linked_sha256'], hardware=cpu, emulation=guest), payload


def audit(dll, library):
    vendor, module, raw, section, decoded = z.program_inputs(dll, library)
    inputs = module, raw, section, decoded, z.MODULE
    narrow, workload = decompression_profile(raw)
    profiles = {'full': z.verified_workload_profile(raw), 'inflate': narrow}
    histories, cold, warm = {}, {}, {}
    with TemporaryDirectory() as directory:
        folder = Path(directory)
        encoder = build_encoder(folder)
        for base in z.BASES:
            for name, wire in profiles.items():
                cold[base, name], histories[base, name] = compare_image(folder, vendor, inputs, wire, encoder, base)
                gc.collect()
        for base, other in zip(z.BASES, reversed(z.BASES), strict=True):
            for learned in profiles:
                payload = histories[other, learned]
                assert payload == histories[base, learned]
                for name, wire in profiles.items():
                    result, _ = compare_image(folder, vendor, inputs, wire, encoder, base, payload)
                    assert result['functions'] == cold[base, learned]['functions']
                    result['matches_fresh_image'] = result['linked_sha256'] == cold[base, name]['linked_sha256']
                    warm[base, learned, name] = result
                    gc.collect()
    low, high = z.BASES
    normalized_cold, normalized_warm, saved = {}, {}, {}
    for learned in profiles:
        assert cold[low, learned] == cold[high, learned]
        normalized_cold[learned] = cold[low, learned]
        data = histories[low, learned]
        saved[learned] = dict(sha256=z.sha(data), bytes=len(data), ranges=read_discovery_ranges(data),
                              auxiliary_pairs=len(read_discovery_pairs(data)))
        normalized_warm[learned] = {}
        for name in profiles:
            result = warm[low, learned, name]
            assert result == warm[high, learned, name] and result['matches_fresh_image'] == (learned == name)
            normalized_warm[learned][name] = result
    assert set(normalized_cold['inflate']['functions']) < set(normalized_cold['full']['functions'])
    return dict(dll_sha256=z.REFERENCE_SHA256, module_sha256=z.MODULE_SHA256, compiler_bases=z.BASES,
                profiles={k: z.sha(v) for k, v in profiles.items()}, inflate_workload=workload, cache=saved,
                cold=normalized_cold, warm=normalized_warm,
                scope='Two measured BTF0 profiles, one Windows zlib PE, four fresh and eight cache-hit compilations. '
                      'Intel ran with modeled Windows services and translated exception handling disabled. '
                      'Hardware executed the selected checksum exports. Emulation also checked the inflate output.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    args.out.write_text(json.dumps(audit(args.dll, library), indent=2, allow_nan=False) + '\n')
