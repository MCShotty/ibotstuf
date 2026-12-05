"""Compare cached function selection, current inlining and unwind output on upstream xxHash."""

import argparse
import gc
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import x86_const as x86

from ibot.reference.discovery_cache import read_discovery_pairs, read_discovery_ranges
from . import audit_intel_cached_translation as cache
from . import audit_intel_xxhash_pe as xx
from .audit_intel_pass_dispatch import observe_instruction_ranges
from .audit_intel_zlib_symbolic_writer import COLD_WRITER
from .audit_package_mono_compiler_intake import DISPATCH_START, FRAME, binary_functions, instruction_shape
from .audit_package_mono_image_writer import function_records
from .audit_package_mono_optimization_passes import run_passes
from .pe_profile_intake import build, build_from_cached_ranges


PROFILES = ('short', 'xxh32_only', 'xxh64_only')
ENTRY_MODES = {'XXH32': {0}, 'XXH64': {1, 2}}
CHECK_EXCEPTION_OUTPUT, ALIGN_UNWIND = 0x15a1db, 0x15a216


def check_routes(cpu, selected, profile_name):
    current = set(xx.PROFILES[profile_name][1])
    for name, modes in ENTRY_MODES.items():
        if name not in selected:
            route = 'source'
        elif modes & current:
            route = 'inlined_in_driver'
        else:
            route = 'translated_entry'
        counts = cpu['entry_visits'][name]
        assert counts[route] == len(xx.BOUNDARIES) * len(modes) and sum(counts.values()) == counts[route]


def compile_profile(folder, vendor, inputs, exports, profiles, current, base, tool, corpus, expected, oracle, *,
                    payload=None, exception_handling):
    module, raw, section, decoded, _ = inputs
    wire = profiles[current]
    if payload is None:
        machine = cache.prepare_cold(vendor, inputs, wire, base, exception_handling=exception_handling)
        source = build(module, section, decoded, wire, tool, base)
        bounds = COLD_WRITER
    else:
        machine = cache.prepare_warm(vendor, inputs, wire, base, payload)
        source = build_from_cached_ranges(module, section, decoded, wire, tool, base, read_discovery_ranges(payload))
        bounds = cache.WARM_PASSES_RETURN, cache.WARM_WRITER_RETURN

    xx.compare_entry(source, xx.InlineGraph(machine, vendor), module, base)
    prediction = xx.predict(source, tool)
    blocks, forms, order, _, _ = prediction
    output = machine.output - base
    built, ranges = xx.rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, base, output,
                                           exception_handling=exception_handling)
    context, = machine.get(FRAME + 0x820, 'Q')
    functions = binary_functions(machine, context)
    shape = instruction_shape(machine, functions)
    observed = run_passes(machine, vendor, context, shape, execute=lambda: machine.run(DISPATCH_START, bounds[0]))
    gates, alignments = [], []

    def observe(vm, pc, size, site):
        if site == CHECK_EXCEPTION_OUTPUT:
            gates.append(machine.get(vm.reg_read(x86.UC_X86_REG_RAX) + 0x30, 'I')[0])
        else:
            alignments.append((vm.reg_read(x86.UC_X86_REG_RDX), vm.reg_read(x86.UC_X86_REG_RSI)))

    hooks = machine.watch((CHECK_EXCEPTION_OUTPUT, ALIGN_UNWIND), observe)
    report = xx.verify_native_prediction(machine, vendor, module, section, prediction, built, ranges,
                                         observed_passes=observed, writer_bounds=bounds)
    for hook in hooks:
        machine.vm.hook_del(hook)
    assert len(report['stages']) == 14 and gates == [int(exception_handling)]
    linked = built[-1]
    records = function_records(machine, machine.output_metadata, len(linked), {r: i for i, r in enumerate(order)})
    sizes = records['region_bytes']
    end = max(span[1] for hot_and_cold in ranges.values() for span in hot_and_cold if span is not None)
    assert sizes['hot_code'] + sizes.get('cold_code', 0) == end
    pad, hot, cold = (sizes.get(k, 0) for k in ('unwind_alignment_padding', 'hot_unwind', 'cold_unwind'))
    assert len(linked) == end + pad + hot + cold
    assert alignments == ([(end, (end + 3) & ~3)] if exception_handling else [])
    assert pad == (-end % 4 if exception_handling else 0)
    assert (bool(hot), bool(cold)) == (exception_handling, exception_handling and any(c for _, c in ranges.values()))
    assert linked[end:end+pad] == bytes(pad)

    mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=base)
    entry = output + ranges[exports['driver']][0][0]
    cpu = xx.execute(folder, mapped.ljust(output, b'\0') + linked, base, entry, exports, ranges, output, corpus, expected, oracle)
    selected = sorted(name for name in (*ENTRY_MODES, 'driver') if exports[name] in ranges)
    check_routes(cpu, selected, current)
    if payload is None:
        payload = machine.serialize(raw, compiler_pairs=True)
    assert sorted(source.functions) == [d.rva for d in read_discovery_ranges(payload) if d.function]
    assert tuple(sorted(read_discovery_pairs(payload))) == tuple(sorted(decoded[1]))
    return dict(selected=selected, layout=ranges, functions_in_writer_order=order, input=source.evidence, stages=report['stages'],
                writer=report['writer'], symbolized_sha256=report['symbolic_inputs_sha256'], linked_sha256=report['linked_sha256'],
                code_sha256=xx.z.sha(linked[:end]), code_bytes=end, linked_bytes=len(linked), region_bytes=sizes,
                unwind_gate=gates[0], unwind_alignment=alignments, writer_records=records['rows'], cpu=cpu), payload


def audit(dll, header, cc):
    assert xx.z.sha(dll.read_bytes()) == xx.z.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    rows, spans = observe_instruction_ranges(dll, vendor, {
        'test_exception_output_before_alignment': (0x15a1cd, 0x15a21d)})
    assert (rows[0x15a1ea].mnemonic, rows[0x15a1ea].op_str) == ('je', '0x15a869')
    assert (rows[0x15a20e].op_str, rows[0x15a212].op_str) == ('rsi, [rdx + 3]', 'rsi, 0xfffffffffffffffc')
    prior = json.loads((xx.z.EVIDENCE / 'xxhash-pe.json').read_bytes())
    oracle = xx.HashOracle()
    corpus = [xx.request_word(n, offset, mode, seed) for n in range(256) for offset in range(8)
              for mode in range(3) for seed in prior['corpus']['seeds']]
    expected = tuple(map(oracle, corpus))
    with TemporaryDirectory() as temporary:
        folder = Path(temporary)
        tool = xx.build_encoder(folder)
        module, raw, section, exports = xx.compile_library(folder, header, cc)
        assert xx.z.sha(raw) == prior['module_sha256']
        decoded = xx.z.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
        inputs = module, raw, section, decoded, xx.MODULE
        wires, measured = {}, {}
        for name in PROFILES:
            wires[name], measured[name] = xx.measure(folder, raw, module.get_memory_mapped_image(), exports['driver'],
                                                     *xx.PROFILES[name], oracle)
            assert measured[name]['profile_sha256'] == prior['profiles'][name]['measured']['profile_sha256']
        cold, warm, caches = {}, {}, {}
        for base in xx.BASES:
            for name in PROFILES:
                pair = {}
                for eh, label in ((True, 'with_unwind'), (False, 'without_unwind')):
                    result, blob = compile_profile(folder, vendor, inputs, exports, wires, name, base, tool, corpus, expected,
                                                   oracle, exception_handling=eh)
                    assert caches.setdefault((base, name), blob) == blob
                    pair[label] = result
                    gc.collect()
                full, bare = pair.values()
                assert full['linked_sha256'] == prior['profiles'][name]['linked_sha256']
                assert full['cpu']['result_sha256'] == prior['source_cpu']['result_sha256']
                for key in ('selected', 'layout', 'stages', 'code_sha256', 'code_bytes', 'symbolized_sha256', 'cpu'):
                    assert full[key] == bare[key], key
                assert cold.setdefault(name, pair) == pair
        for base, learned_base in zip(xx.BASES, reversed(xx.BASES), strict=True):
            for history in PROFILES:
                payload = caches[learned_base, history]
                assert payload == caches[base, history]
                across = {}
                for current in PROFILES:
                    result, _ = compile_profile(folder, vendor, inputs, exports, wires, current, base, tool, corpus,
                                                expected, oracle, payload=payload, exception_handling=False)
                    assert result['selected'] == cold[history]['without_unwind']['selected']
                    if current == history:
                        bare = cold[current]['without_unwind']
                        assert (result['linked_sha256'], result['cpu']) == (bare['linked_sha256'], bare['cpu'])
                    across[current] = result
                    gc.collect()
                assert warm.setdefault(history, across) == across
    saved = {}
    for name in PROFILES:
        blob = caches[xx.BASES[0], name]
        saved[name] = dict(bytes=len(blob), sha256=xx.z.sha(blob), ranges=read_discovery_ranges(blob), pairs=read_discovery_pairs(blob))
    return dict(dll_sha256=xx.z.REFERENCE_SHA256, module_sha256=prior['module_sha256'], header_sha256=xx.HEADER_HASH,
                placements=xx.BASES, profiles=measured, corpus=prior['corpus'], native_instructions=spans, caches=saved,
                fresh=cold, cached=warm, scope='All compilations used the original DLL with modeled Windows services. '
                    'Fresh compilations used both exception-output settings. Cache hits used exception output off. '
                    'The PE code ran on x86-64 hardware and the result oracle was the native Linux xxHash 0.8.3 library.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--header', type=Path, required=True)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.header, args.cc), indent=2, sort_keys=True) + '\n')
