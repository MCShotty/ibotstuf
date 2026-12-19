"""Compare Intel's late vector selection, linked output, and execution on a profiled Windows PE."""

import argparse
from collections import Counter
from hashlib import sha256, sha512
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import capstone
import pefile

from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.reference.inline_module import InlineOptions
from ibot.reference.late_vector_opcodes import classify_opcodes
from ibot.reference.late_vector_screen import DEVECTOR, REVECTOR
from . import audit_intel_zlib_compilation as z
from .audit_intel_devector_pruning import CUT_EDGE
from .audit_intel_inline_policy_pe import compile_numerical_dll
from .audit_intel_profiled_table_addressing import BASES
from .audit_intel_revector_admission import WIDEN_VECTOR_BLOCK
from .audit_intel_speculative_filter_pe import trace_integer_calls
from .audit_intel_vector_pairs import DE_PAIR, RE_PAIR, VectorPairProbe
from .audit_intel_x86_shortening import OPCODE_COUNT
from .audit_intel_zlib_inlining import InlineGraph
from .audit_intel_zlib_late_vectors import Compiler, LateLoops
from .audit_intel_zlib_pe_pipeline import compare_entry
from .audit_package_mono_compiler_intake import FRAME, binary_functions, instruction_shape
from .audit_package_mono_optimization_passes import run_passes
from .decoded_dispatch_pipeline import verify_native_prediction
from .llvm19_mc import build_encoder, wide_register_opcodes
from .mono_symbolic_image import rebuild_with_ranges
from .nt_store_profile import FixtureText
from .pe_profile_dispatch import predict
from .pe_profile_intake import build
from .zlib_workload import BranchTrace


MODULE = 'twins.dll'
FIXTURE = Path(__file__).with_name('fixtures') / 'late_vector_siblings.S'
CHECK_INPUTS = (0, 1, 2, 3, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff)


def compare_classifiers(vendor, tool):
    probe = VectorPairProbe(vendor)
    wide = wide_register_opcodes(tool)
    ours = classify_opcodes(probe.opcodes, wide)
    names = sorted(ours, key=probe.opcodes.__getitem__)
    assert len(names) == OPCODE_COUNT
    digest = sha256()
    totals = Counter()
    for start in range(0, len(names), 256):
        for name, observed in probe.opcode_classes(names[start:start + 256]).items():
            assert observed == ours[name], (name, observed, ours[name])
            digest.update(name.encode() + b'\0' + bytes(observed))
            totals.update(excluded=observed[0], re_excluded=observed[1], vector=observed[2],
                          arithmetic_family=int(bool(observed[3])))
    return dict(opcodes=len(names), upstream_wide_operand=len(wide), totals=dict(totals), sha256=digest.hexdigest())


def result_bits(inner, unequal, packed, caller):
    value = float(4 * inner * (2 if unequal and packed else 1))
    return struct.unpack('<I', struct.pack('<f', value))[0] ^ (53 if caller else 0)


def collect_profile(folder, raw, entry, total, vector_calls, expected_result, *, module_name=MODULE, inputs=None):
    mapped = pefile.PE(data=raw).get_memory_mapped_image()
    if inputs is None:
        inputs = [int(i < vector_calls) for i in range(total)]
    assert len(inputs) == total and sum(n & 1 for n in inputs) == vector_calls
    observations = trace_integer_calls(folder, mapped, [(entry, n) for n in inputs], fixture_base=BASES[0])
    paths = Counter()
    for n, (answer, path) in zip(inputs, observations, strict=True):
        assert answer == expected_result(n)
        paths[path] += 1
    branches, intervals = Counter(), Counter()
    for path, occurrences in paths.items():
        trace = BranchTrace(0)
        text = FixtureText(0, mapped)
        for pc in path:
            if pc in trace.instructions:
                size = trace.instructions[pc][1]
            else:
                size = next(trace.decode.disasm(mapped[pc:pc+15], pc)).size
            trace.observe(text, pc, size)
        trace.leave()
        for key, count in trace.branches.items():
            branches[key] += count * occurrences
        for key, count in trace.intervals.items():
            intervals[key] += count * occurrences
    wire = write_file_hash_profile(module_name, sha512(raw).digest(),
                                   [(a, b, n, 0) for (a, b), n in sorted(branches.items())],
                                   [(a, b, n) for (a, b), n in sorted(intervals.items())])
    return wire, dict(training_calls=total, scalar_calls=total-vector_calls, vector_calls=vector_calls,
                      observed_instructions=sum(len(path)*n for path, n in paths.items()), profile_sha256=z.sha(wire))


def execute_checks(folder, mapped, entries, inner, unequal, specialized, base, *, alternate_entry_bit=0):
    cases = [(name, addr, n) for name, addr in sorted(entries.items()) for n in CHECK_INPUTS]
    observed = trace_integer_calls(folder, mapped, [(addr, n) for _, addr, n in cases], fixture_base=base)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    opcodes, routes, results = {}, {}, {}
    digest = sha256()
    for (name, _, n), (answer, path) in zip(cases, observed, strict=True):
        for pc in set(path) - opcodes.keys():
            opcodes[pc] = next(decoder.disasm(mapped[pc:pc+15], pc)).mnemonic
        counts = Counter(opcodes[pc] for pc in path)
        packed = bool(n & 1) and name not in specialized
        assert (counts['vaddss'], counts['vaddps']) == ((0, 4*inner) if packed else (4*inner, 0))
        assert answer == result_bits(inner, unequal, packed, name == 'driver')
        route = name + ('_odd' if n & 1 else '_even')
        if alternate_entry_bit:
            route += '_entry_b' if n & alternate_entry_bit else '_entry_a'
        row = dict(scalar_adds=counts['vaddss'], packed_adds=counts['vaddps'], steps=len(path), return_bits=answer)
        assert routes.setdefault(route, row) == row
        results[name, n] = answer
        digest.update(struct.pack(f'<III{len(path)}I', n, answer, len(path), *path))
    return dict(checked_calls=len(cases), paths_sha256=digest.hexdigest(), routes=routes), results


def compare(folder, vendor, bundle, wire, tool, base, passes, inline, *, expect_pair, expect_cut, inner, unequal,
            observe=None, specialized_owner=None, devector_hoist=False, alternate_entry_bit=0):
    module, raw, section, exports = bundle
    mapped = pefile.PE(data=raw).get_memory_mapped_image(ImageBase=base)
    decoded = z.independent_decode(module.get_data(section.VirtualAddress, section.Misc_VirtualSize), section.VirtualAddress)
    source = build(module, section, decoded, wire, tool, base)
    settings = {key: 1 for name, key in ((DEVECTOR, 'DoDeVector'), (REVECTOR, 'DoReVectorizer')) if name in passes}
    if not inline:
        settings['DoInline'] = 0
    machine = Compiler(vendor, module, raw, base, settings, filename=MODULE)
    z.writer.initialize_handler_cache(machine, vendor)
    discovery = z.replay(vendor, module, section, wire, decoded, base, filename=MODULE)
    z.writer.replay_compiler(machine, vendor, module, section, wire, decoded, discovery, base)
    compare_entry(source, InlineGraph(machine, vendor), module, base)
    prediction = predict(source, tool, late_vector_passes=passes, inline_options=InlineOptions() if inline else None,
                         devector_hoist=devector_hoist)
    blocks, forms, order, _, decisions = prediction
    output = machine.output - base
    built, ranges = rebuild_with_ranges(module, source.discovery, blocks, order, forms, tool, base, output)
    ctx, = machine.get(FRAME + 0x820, 'Q')
    loops = LateLoops(machine, ctx)
    extra = observe(machine, vendor) if observe is not None else None
    visits = Counter()
    sites = {DE_PAIR: 'de_pair', RE_PAIR: 're_pair', CUT_EDGE: 'cut', WIDEN_VECTOR_BLOCK: 'widen'}
    machine.watch(sites, lambda vm, pc, size, site: visits.update((sites[site],)))
    actual = run_passes(machine, vendor, ctx, instruction_shape(machine, binary_functions(machine, ctx)), settings=settings)
    tables, _ = loops.summary()
    edges = decisions.get('late_vector_pairs', {})
    for name in passes:
        predicted_checks = decisions['late_vector_checks'][name]
        assert predicted_checks == [[*row, n] for row, n in sorted(tables[name].items())], (name, predicted_checks, tables[name])
        selected = [p for p in edges.get(name, []) if 'vector' in p]
        assert len(selected) == visits['de_pair' if name == DEVECTOR else 're_pair']
    cut_count = sum(len(p['cut_edges']) for p in edges.get(DEVECTOR, []) if 'cut_edges' in p)
    assert visits['de_pair'] + visits['re_pair'] == expect_pair and cut_count == visits['cut'] == expect_cut
    assert not visits['widen']
    exact = verify_native_prediction(machine, vendor, module, section, prediction, built, ranges,
                                     settings=settings, observed_passes=actual)
    source_check, original_returns = execute_checks(folder, mapped, exports, inner, unequal, set(), base,
                                                   alternate_entry_bit=alternate_entry_bit)
    entries = {name: output + ranges[rva][0][0] for name, rva in exports.items()}
    specialized = set()
    changed = {row['name']: row['changed_function_rvas'] for row in actual['passes'] if row['name'] in passes}
    if expect_cut:
        owner = specialized_owner or ('driver' if inline else 'kernel')
        assert changed[DEVECTOR] == [exports[owner]]
        specialized = {'driver'} if owner == 'driver' else {'kernel', 'driver'}
    linked_check, linked_returns = execute_checks(folder, mapped.ljust(output, b'\0') + built[-1], entries, inner,
                                                 unequal, specialized, base, alternate_entry_bit=alternate_entry_bit)
    differences = [[name, n] for (name, n), value in original_returns.items() if value != linked_returns[name, n]]
    assert len(differences) == (len(specialized) * len(CHECK_INPUTS) // 2 if unequal else 0)
    result = dict(inline=inline, settings=settings, native_events=dict(visits), pairs=edges,
                initial_loop_checks=decisions.get('late_vector_checks', {}), changed_functions=changed,
                passes=[r['name'] for r in actual['passes']], symbolic_inputs_sha256=exact['symbolic_inputs_sha256'],
                linked_bytes=len(built[-1]), linked_sha256=exact['linked_sha256'], source_cpu=source_check,
                linked_cpu=linked_check, changed_returns=differences)
    if extra is not None:
        result.update(extra.check(folder, mapped, exports, output, built[-1], entries, base, specialized, edges))
    return result


def audit(dll, cc):
    assert z.sha(dll.read_bytes()) == z.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    # inner iterations, unequal addends, runs, vector runs, enabled passes, inline, accepted pairs, cuts.
    scenarios = {
        'disabled': (3, False, 3000, 0, (), True, 0, 0),
        'scalar_only': (3, False, 3000, 0, (DEVECTOR, REVECTOR), True, 1, 1),
        'one_vector_call': (3, False, 3000, 1, (DEVECTOR,), True, 0, 0),
        'below_loop_threshold': (3, False, 2499, 0, (DEVECTOR,), True, 0, 0),
        'at_both_thresholds': (3, False, 2500, 0, (DEVECTOR,), True, 1, 1),
        'below_guard_threshold': (4, False, 2499, 0, (DEVECTOR,), True, 1, 0),
        'separate_callee': (3, False, 3000, 0, (DEVECTOR,), False, 1, 1),
        'vector_without_store': (3, False, 3000, 3000, (REVECTOR,), True, 1, 0),
        'unequal_addends': (3, True, 3000, 0, (DEVECTOR,), True, 1, 1),
        'unequal_one_vector_call': (3, True, 3000, 1, (DEVECTOR,), True, 0, 0),
    }
    results, modules, profiles = {}, {}, {}
    with TemporaryDirectory() as temporary:
        folder = Path(temporary)
        tool = build_encoder(folder)
        classes = compare_classifiers(vendor, tool)
        for name, (inner, unequal, total, vectors, passes, inline, pairs, cuts) in scenarios.items():
            if (inner, unequal) not in modules:
                modules[inner, unequal] = compile_numerical_dll(folder, cc, MODULE, FIXTURE, '',
                                            flags=(f'-DINNER_TRIPS={inner}', f'-DUNEQUAL_ADDENDS={int(unequal)}'),
                                            preferred_base=BASES[0])
            bundle = modules[inner, unequal]
            _, raw, _, exports = bundle
            key = inner, unequal, total, vectors
            if key not in profiles:
                profiles[key] = collect_profile(folder, raw, exports['driver'], total, vectors,
                                                lambda n: result_bits(inner, unequal, n, True))
            wire, measured = profiles[key]
            records = [compare(folder, vendor, bundle, wire, tool, base, passes, inline,
                               expect_pair=pairs, expect_cut=cuts, inner=inner, unequal=unequal) for base in BASES]
            assert records[0] == records[1]
            results[name] = dict(module_sha256=z.sha(raw), inner_trips=inner, unequal_addends=unequal,
                                 measured=measured, **records[0])
    return dict(dll_sha256=z.REFERENCE_SHA256, load_addresses=BASES, opcode_classification=classes,
                check_inputs=CHECK_INPUTS, scenarios=results)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, sort_keys=True) + '\n')
