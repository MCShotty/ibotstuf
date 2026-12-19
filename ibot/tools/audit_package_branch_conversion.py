"""Measure Intel's branch conversion thresholds on the complete packaged profiles."""

import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import gc
from hashlib import sha256
import json
from pathlib import Path
import platform
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile

from ibot.reference.decoded_profile_counts import CountBlock, expand_decoded_ranges
from ibot.reference.mispredict import DEFAULT_OPTIONS, MASK32, branch_is_eligible
from ibot.reference.profile_records import BRANCH, RANGE, U64_MAX, profile_vectors
from . import audit_intel_profiled_region_image as image_writer
from .audit_intel_application_overrides import DEFAULTS, ApplicationOverrideProbe, observe as observe_overrides
from .audit_intel_application_presets import READY
from .audit_intel_direct_call_profiles import CALLEE, CALLER, samples, sources
from .audit_intel_mispredict_admission import BLOCK, BLOCK_PTR, MispredictAdmissionProbe
from .audit_intel_module_writer_relocations import ModuleRelocationWriter
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pass_gates import GateProbe, RANGES as GATE_RANGES, discover_gates, settings
from .audit_intel_profiled_mispredict_regions import FINISHED
from .audit_intel_profiled_region_conversion import ProfiledConversionProbe
from .audit_intel_secondary_entry_profiles import MODULE_BASES
from .audit_intel_static_exception_directory import StaticExceptionDirectoryProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import OPCODE_COUNT
from .audit_package_ranges_to_edges import BASE, RangeExpansionProbe
from .audit_package_trace_catalog import EVIDENCE, read_catalog
from .check_layout_returns import C_DRIVER


# Two independently identified ACMirage images record this same address pair.
WITNESS_MODULE = 'ACMirage.exe'
WITNESS_SOURCE = 0x385c826
WITNESS_TARGET = 0x385c86d


def pass_settings(dll, image):
    instructions, _ = observe_instruction_ranges(dll, image, GATE_RANGES)
    defaults = settings(image, instructions)
    slot, = (slot for slot, value in defaults.items() if value['name'] == 'Settings::DoMispredictOpt')
    gate, = (g for g in discover_gates(instructions) if g.slot == slot)
    dispatch = GateProbe(image)
    default = defaults[slot]['value']
    assert default == 1 and dispatch.admitted(gate, default)
    _, applications, indices, literals = observe_overrides(dll, image)
    overrides = ApplicationOverrideProbe(image, applications, indices, literals)
    assert 0x80 + 8 * indices['Settings::DoMispredictOpt'] == slot
    groups = defaultdict(list)
    for app in applications:
        if app['callback_rva']:
            groups[app['callback_rva']].append(app['name'])
    results = []
    for address, names in groups.items():
        enabled = []
        for initial in (0, default):
            context, _ = overrides.seed_options(DEFAULTS, False)
            option, = overrides.get(context + slot, 'Q')
            overrides.put(option + 0x30, 'I', initial)
            overrides.call(address, READY, context)
            final_pointer, = overrides.get(context + slot, 'Q')
            final, = overrides.get(final_pointer + 0x30, 'I')
            enabled.append(dispatch.admitted(gate, final))
        results.append(dict(callback_rva=address, names=names, admitted_from_off_and_on=enabled))
    return dict(registered_names=len(applications), names_with_callback=sum(map(len, groups.values())),
                constructor_default=default, dispatcher_rva=gate.start, callbacks=results)


def classify_profile(raw, probe):
    root, = struct.unpack_from('<I', raw)
    branches, ranges = profile_vectors(raw, root)
    counts = Counter(branch_records=len(branches) // BRANCH.size, interval_records=len(ranges) // RANGE.size)
    destinations = set()
    sources_seen, multiple = set(), set()
    hot = []
    highest_miss = 0
    for sm, tm, source, target, taken, misses in BRANCH.iter_unpack(branches):
        assert sm == tm == 0 and (source, target) not in destinations
        destinations.add((source, target))
        if source in sources_seen:
            multiple.add(source)
        sources_seen.add(source)
        assert misses != U64_MAX and misses <= taken
        counts['positive_misses' if misses else 'zero_misses'] += 1
        highest_miss = max(highest_miss, misses)
        if misses >= DEFAULT_OPTIONS.min_mispredict_count:
            hot.append((source, target, taken, misses))
    counts.update(unique_sources=len(sources_seen), multiple_destination_sources=len(multiple),
                  rows_meeting_miss_minimum=len(hot))
    counts['multiple_destination_rows_meeting_minimum'] = sum(s in multiple for s, *_ in hot)
    direct = sorted(row for row in hot if row[0] not in multiple)
    assert len(direct) + counts['multiple_destination_rows_meeting_minimum'] == len(hot)
    addresses = [row[0] for row in direct]
    # An interval ending at a branch records arrival at the instruction. Continuing
    # past the branch requires an end strictly greater than its source address.
    deltas = [0] * (len(addresses) + 1)
    for sm, tm, first, last, weight in RANGE.iter_unpack(ranges):
        assert sm == tm == 0 and first <= last and weight != U64_MAX
        counts['forward_intervals' if first < last else 'single_address_intervals'] += 1
        left, right = bisect_left(addresses, first), bisect_left(addresses, last)
        deltas[left] += weight
        deltas[right] -= weight
    reports = []
    crossing = 0
    executions_per_miss, remainder = divmod(100, DEFAULT_OPTIONS.min_known_rate_percent)
    assert remainder == 0
    for index, (source, target, taken, misses) in enumerate(direct):
        crossing += deltas[index]
        assert 0 <= crossing <= MASK32 - taken
        # All denominators in this corpus fit the DLL's unsigned 32-bit addition.
        # Under that condition the default 5% rate decreases monotonically.
        budget = executions_per_miss * misses - taken
        accepted = {}
        endpoints = {0, crossing}
        if budget >= 0:
            endpoints.update((budget, budget + 1))
        for fall in sorted(endpoints):
            total = taken + fall
            assert total <= MASK32
            native = probe.branch(2, ('jcc',), total, taken, fall, misses)
            assert native == branch_is_eligible(2, True, total, taken, fall, misses) == (fall <= budget)
            accepted[fall] = native
        counts['native_threshold_checks'] += len(accepted)
        with_none, with_all = accepted[0], accepted[crossing]
        if with_all:
            counts['pass_at_both_endpoints'] += 1
        elif with_none:
            counts['depends_on_interval_coverage'] += 1
        else:
            counts['fail_at_both_endpoints'] += 1
        reports.append(dict(source_rva=source, target_rva=target, taken=taken, mispredicted=misses,
                            crossing_interval_weight=crossing, max_fallthrough_at_five_percent=budget,
                            admitted_without_intervals=with_none, admitted_with_all_crossing=with_all))
    assert crossing + deltas[-1] == 0
    return dict(counts=dict(counts), highest_recorded_miss_count=highest_miss, single_destination_rows=reports)


def intervals_at(raw, source):
    root, = struct.unpack_from('<I', raw)
    _, ranges = profile_vectors(raw, root)
    return [(a, b, n) for _, _, a, b, n in RANGE.iter_unpack(ranges) if a <= source <= b]


def expand_witness(probe, record, intervals, entry):
    source, target = record['source_rva'], record['target_rva']
    assert target == WITNESS_TARGET and all(b < target for _, b, _ in intervals)
    # Model a short forward conditional, a linear arm and a common return. The
    # records keep their original RVAs, order, counts and endpoint inclusion.
    next_pc, end = source + 2, target + 1
    layout = ((entry, next_pc, source), (next_pc, target, target - 1), (target, end, target))
    edges = ((2, 1), (2,), ())
    blocks = [CountBlock(*block, tuple(layout[i][0] for i in targets), 0)
              for block, targets in zip(layout, edges, strict=True)]
    taken, misses = record['taken'], record['mispredicted']
    writes, _, _ = expand_decoded_ranges(blocks, {(source, target): taken}, intervals)
    records = b''.join(RANGE.pack(0, 0, *row) for row in intervals)
    probe.check(WITNESS_MODULE, BRANCH.pack(0, 0, source, target, taken, misses), records,
                ((entry, end, layout, edges),), list(writes))
    outgoing = probe.read_tree(probe.output + 0x20)[BASE + source]
    assert outgoing[BASE + target] == (taken, misses)
    fall = outgoing.get(BASE + next_pc, (0, 0))
    assert fall[0] == sum(n for first, last, n in intervals if entry <= first and next_pc <= last)
    assert len(outgoing) == 1 + bool(fall[0])
    return dict(function_start_rva=entry, committed_interval_rows=len(writes),
                taken_edge=outgoing[BASE + target], fallthrough_edge=fall)


def translated_caller(image, decoder, registers, cs, encoder, relocations, directory, counts):
    taken, misses = counts['taken_edge']
    fall, fall_misses = counts['fallthrough_edge']
    total = taken + fall
    probe = ProfiledConversionProbe(image)
    # Keep the two terminal edge counts intact through inlining by supplying equal
    # entry weights. Only the original interval reader above uses the game's RVAs.
    cc = 5
    functions, call_at = sources(1, 0, bytes.fromhex('75044889d090c3'))
    probe.build_module(decoder, registers, cs, functions, call_at, 0, ())
    rows = samples(call_at, 0, 'missing', total, total, (taken, misses))
    callee = CALLEE - MODULE_BASES[0]
    if fall:
        rows.append((0, 0, callee, callee + 2, fall, fall_misses))
    states, annotation = probe.apply_profile(functions, call_at, rows, False)
    assert annotation is None
    assert states[CALLEE]['blocks'][0]['successors'] == [(6, taken, misses), (2, fall, fall_misses)]
    probe.inline(False)
    assert probe.clone_count == 1
    owner = probe.functions[CALLER]
    head = probe.describe_graph(probe.vector(owner + 0x3e0), (probe.call_symbol,))[0]
    assert head[0] == total and [(n, m) for _, n, m in head[2]] == [(taken, misses), (fall, fall_misses)]
    selected = bool(probe.regions(owner, DEFAULT_OPTIONS.max_region_instructions,
                                  DEFAULT_OPTIONS.max_region_blocks)['regions'])
    assert selected == branch_is_eligible(2, True, total, taken, fall, misses)
    if selected:
        converted = probe.run_conversion('triangle', cc, 'default')
        assert converted['installed']
        image_writer.finish_driver(probe, converted)
    else:
        probe.setup_conversion(dry_run=False, stack_limit=DEFAULT_OPTIONS.max_stack_instructions)
        image_writer.finish_driver(probe, dict(selected_for_rewrite=False, installed=False), start=FINISHED)
    translated, _ = image_writer.place_functions(probe, relocations, encoder, 'triangle')
    pe, code, image_hash, _ = image_writer.emit_image(probe, directory, translated, functions, cs)
    start = translated.positions[CALLER, 0]
    end = min((off for (fn, idx), off in translated.positions.items() if fn != CALLER and idx == 0 and off > start),
              default=len(code))
    body = code[start:end]
    instructions = list(cs.disasm(body, start))
    assert sum(ins.size for ins in instructions) == len(body)
    cmovs = [i.mnemonic for i in instructions if i.mnemonic.startswith('cmov')]
    jumps = [i.mnemonic for i in instructions if i.group(capstone.CS_GRP_JUMP) and i.mnemonic != 'jmp']
    assert len(cmovs) == int(selected) and len(jumps) == int(not selected)
    comparisons, changed_flags = image_writer.check_execution(pe, translated.positions, cc, 'triangle', selected)
    return dict(execution_count=total, admitted=selected, source_callee=functions[CALLEE].hex(),
                source_caller=functions[CALLER].hex(), translated_caller=body.hex(), cmovs=cmovs,
                conditional_jumps=jumps, pe_sha256=image_hash, original_translated_comparisons=comparisons,
                differing_return_flags=changed_flags)


def check_hardware(witnesses):
    if (platform.system(), platform.machine()) != ('Linux', 'x86_64'):
        raise RuntimeError('The return-value comparison uses a Linux x86-64 host')
    lines, declarations, entries = ['.text'], [], []
    for case in witnesses:
        for row in case['windows']:
            n = len(entries)
            for role in ('source_callee', 'source_caller', 'translated_caller'):
                if role == 'source_caller':
                    lines.append(f'.org .Lsource_callee_{n} + {CALLER - CALLEE}, 0x90')
                data = bytes.fromhex(row[role])
                lines.extend((f'.L{role}_{n}:', '.byte ' + ', '.join(map(hex, data))))
            names = []
            for role in ('source_caller', 'translated_caller'):
                name = f'{role}_{n}'
                declarations.append(f'extern Leaf {name};')
                names.append(name)
                # The driver supplies ZF, incoming RAX, RCX and RDX as SysV arguments.
                lines.extend((f'.globl {name}', name + ':', 'movq %rsi, %rax', 'xchgq %rcx, %rdx',
                              'cmpq $1, %rdi', f'jmp .L{name}'))
            entries.append('{' + ', '.join(names) + ', {1, 2}}')
    lines.append('.section .note.GNU-stack,"",@progbits')
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        (directory / 'caller.S').write_text('\n'.join(lines) + '\n')
        (directory / 'returns.c').write_text(C_DRIVER.replace('DECLARATIONS', '\n'.join(declarations))
                                             .replace('ENTRIES', ',\n'.join(entries)))
        subprocess.run(['cc', '-std=c11', '-O2', 'caller.S', 'returns.c', '-o', 'returns'], cwd=directory, check=True)
        comparisons = int(subprocess.check_output(['./returns'], cwd=directory))
    assert comparisons == len(entries) * 64
    return dict(host='Linux x86-64', input_register_patterns=32, zero_flag_values=2,
                original_translated_caller_pairs=comparisons)


def audit(dll, tables, members):
    raw_dll = dll.read_bytes()
    if sha256(raw_dll).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Expected Intel translator 1.0.10072.1125')
    image = pefile.PE(data=raw_dll)
    dispatch = pass_settings(dll, image)
    _, hashes, manifests, _, _, files = read_catalog(tables, members)
    identities = {v['profile']: v for v in manifests.values()}
    previous = json.loads((EVIDENCE / 'package-btf0.json').read_bytes())
    gate = MispredictAdmissionProbe(image)
    gate.put(BLOCK_PTR, 'Q', BLOCK)
    profiles, totals, inputs = {}, Counter(), []
    for name, item in sorted(files.items()):
        raw = (members / item['member']).read_bytes()
        digest = sha256(raw).hexdigest()
        assert raw[4:8] == b'BTF0' and len(raw) == item['size_bytes'] and digest == previous['profiles'][name]['sha256']
        inventory = classify_profile(raw, gate)
        identity = identities[name]
        profiles[name] = dict(module=identity['module'], identity=identity['identity'], sha256=digest, **inventory)
        totals.update(inventory['counts'])
        totals['profiles_meeting_miss_minimum'] += bool(inventory['counts']['rows_meeting_miss_minimum'])
        if identity['module'] == WITNESS_MODULE:
            row, = (r for r in inventory['single_destination_rows'] if r['source_rva'] == WITNESS_SOURCE)
            inputs.append((name, row, intervals_at(raw, WITNESS_SOURCE)))

    ranges = RangeExpansionProbe(image)
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    call_opcode = next(i for i in range(OPCODE_COUNT) if encoder.opcode_name(i) == 'CALL64pcrel32')
    relocations, directory = ModuleRelocationWriter(image, call_opcode), StaticExceptionDirectoryProbe(image)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    witnesses = []
    for name, row, intervals in inputs:
        starts = sorted({a for a, _, _ in intervals})
        windows = []
        assert starts[0] == WITNESS_SOURCE - 198 and starts[1] == WITNESS_SOURCE - 102
        assert row['crossing_interval_weight'] == sum(n for _, b, n in intervals if b > WITNESS_SOURCE)
        for entry in (starts[0], starts[1], WITNESS_SOURCE):
            counts = expand_witness(ranges, row, intervals, entry)
            output = translated_caller(image, decoder, registers, cs, encoder, relocations, directory, counts)
            windows.append(dict(**counts, **output))
            gc.collect()
        witnesses.append(dict(profile=name, intervals=intervals, windows=windows))
    assert len(inputs) == 2 and {w['windows'][0]['admitted'] for w in witnesses} == {False, True}
    assert all(all(window['admitted'] for window in w['windows'][1:]) for w in witnesses)
    assert len(profiles) == 32
    thresholds = dict(minimum_block_executions=DEFAULT_OPTIONS.min_execution_count,
                      minimum_known_mispredictions=DEFAULT_OPTIONS.min_mispredict_count,
                      minimum_rate_percent=DEFAULT_OPTIONS.min_known_rate_percent)
    return dict(dll_sha256=REFERENCE_SHA256, msi_tables_sha256=hashes, pass_setting=dispatch,
                thresholds=thresholds, totals=dict(totals),
                profiles=profiles, same_address_witnesses=witnesses, hardware=check_hardware(witnesses),
                assumptions=['Each record is attached once. One recorded destination supplies the first edge '
                             'of a two-successor conditional.',
                             'The upper bound sums same-image intervals with first <= source < last. '
                             'The decoded graph and function bounds determine which intervals the importer accepts.',
                             'Corpus totals precede any inferred counts, inlining or region legality checks.',
                             'The numerical caller uses a short JNE over a register move. Function bounds for the '
                             'original-RVA interval replay and equal entry weights for inlining were supplied.'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('tables', type=Path)
    parser.add_argument('--members', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.tables, args.members), indent=2) + '\n')


if __name__ == '__main__':
    main()
