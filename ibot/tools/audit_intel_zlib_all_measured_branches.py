"""Verify the original and reconstructed zlib images with controlled misses on all measured branches."""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
import traceback
import zlib

import capstone
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UcError, x86_const as x

from ibot.reference import mispredict as mp
from ibot.reference.branch_profile_writer import write_file_hash_profile
from ibot.reference.decoded_mispredict import screen_function_regions
from ibot.reference.decoded_nested_mispredict import terminal_jcc_index
from ibot.reference.guarded_block_layout import JCC
from . import audit_intel_zlib_compilation as z
from . import audit_package_mono_image_writer as writer
from .audit_intel_zlib_instruction_regions import ScreeningFailure, observe_native_screening, pass_range
from .audit_intel_zlib_pe_pipeline import compare_run
from .audit_package_mono_early_cfg import EarlyBlocks, decoded
from .audit_package_mono_optimization_passes import DISPATCH_RETURN, DISPATCH_START
from .audit_package_mono_symbolic_writer import native_blocks
from .decoded_dispatch_pipeline import branch_conversion_tables
from .decoded_region_observation import observe_regions
from .llvm19_mc import build_encoder
from .zlib_workload import BranchTrace, ZlibMachine, execute_translated_exports, exercise_workload


REPETITIONS = 4096
PROFILE_SHA256 = 'f89f7b3bebb8a11fbdbe9a534ab3eaa60cab948401ddfb0856a28dcf21dc1a83'
ZERO_MISS_SHA256 = 'b898270c1f5f32f9591ee8a57f2d6b98c77903e8c9d4575114005be6d7a1ca23'


def measured_profile(module, raw, *, zero_miss=False):
    """Choose conditional transfers using the PE instructions actually seen by the trace."""
    base = z.PROFILE_BASES[0]
    trace = BranchTrace(base)
    guest = ZlibMachine(raw, base, trace=trace)
    cases = exercise_workload(guest)
    assert len(cases) == 12
    disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    disassembler.detail = True
    controls = {}
    for va, size, _, always, conditional in sorted(trace.instructions.values()):
        if always or not conditional:
            continue
        pc = va - base
        instruction, = disassembler.disasm(module.get_data(pc, size), pc)
        if instruction.op_count(capstone.x86.X86_OP_IMM) != 1:
            continue
        target = instruction.operands[0].imm
        taken = trace.branches.get((pc, target), 0)
        visits = sum(n for (first, last), n in trace.intervals.items() if first <= pc <= last)
        assert 0 <= taken <= visits and visits
        scaled_taken, scaled_visits = taken * REPETITIONS, visits * REPETITIONS
        misses = 0 if zero_miss else min(scaled_taken, max(10_000, (scaled_visits + 9) // 10))
        controls[pc] = dict(target_rva=target, condition=instruction.mnemonic,
                            measured_visits=visits, measured_taken=taken, scaled_visits=scaled_visits,
                            scaled_taken=scaled_taken, controlled_misses=misses)

    digest = hashlib.sha512(raw).digest()
    branches = [(a, b, n, 0) for (a, b), n in sorted(trace.branches.items())]
    intervals = [(a, b, n) for (a, b), n in sorted(trace.intervals.items())]
    baseline = write_file_hash_profile(z.MODULE, digest, branches, intervals)
    prior = json.loads((z.EVIDENCE / 'zlib-compilation.json').read_bytes())
    assert z.sha(baseline) == prior['profile_sha256']
    taken_sites = {a: r['controlled_misses'] for a, r in controls.items() if r['measured_taken']}
    for a, b, n, _ in branches:
        if a in controls:
            assert (b, n) == (controls[a]['target_rva'], controls[a]['measured_taken'])
    assert len(controls) == 615 and len(taken_sites) == 332
    claimed = [(a, b, n * REPETITIONS, taken_sites.get(a, 0)) for a, b, n, _ in branches]
    scaled = [(a, b, n * REPETITIONS) for a, b, n in intervals]
    wire = write_file_hash_profile(z.MODULE, digest, claimed, scaled)
    assert z.sha(wire) == (ZERO_MISS_SHA256 if zero_miss else PROFILE_SHA256)
    measured = dict(cases=cases, instructions=trace.visits, host_zlib=zlib.ZLIB_RUNTIME_VERSION,
                    imports=dict(sorted(guest.import_calls.items())))
    profile = dict(measurement_base=base, measured_sha256=z.sha(baseline), sha256=z.sha(wire), bytes=len(wire),
                   repetitions=REPETITIONS, observed_conditionals=len(controls),
                   conditionals_with_taken_rows=len(taken_sites),
                   controlled_taken_rows=sum(n > 0 for n in taken_sites.values()),
                   observed_only_fallthrough=len(controls) - len(taken_sites),
                   branch_rows=len(branches), interval_rows=len(intervals),
                   branch_executions=sum(n for _, _, n, _ in claimed),
                   interval_executions=sum(n for _, _, n in scaled), branches=controls)
    return measured, profile, wire


def candidate_screening(functions, tables):
    """Predict screening from the PE-derived graph by function RVA and owned block ordinal."""
    _, _, _, _, _, flags, _ = tables
    result = {}
    for owner, function in functions.items():
        if not function.has_optimizable_cfg:
            continue
        ordinals = {block.label: i for i, block in enumerate(function.blocks)}
        heads = {}
        for block in function.blocks:
            terminal = terminal_jcc_index(block, flags)
            if terminal is None:
                continue
            a, b = block.successors
            if mp.branch_is_eligible(2, True, block.count, a.samples, b.samples, a.misses):
                heads[block.label] = block.code[terminal].location or None
        if not heads:
            continue

        def instruction_ordinal(check):
            label, index, opcode, reason = check
            return ordinals[label], index, opcode, reason

        for decision in screen_function_regions(function, heads, tables):
            failure = decision.failure
            if failure is not None:
                rejected = instruction_ordinal(failure.instruction) if failure.instruction is not None else None
                head = ordinals[failure.head_label] if failure.head_label is not None else None
                failure = ScreeningFailure(failure.kind, rejected, head)
            checks = tuple(map(instruction_ordinal, decision.checks))
            events = tuple((kind, ordinals[label], ordinals[target] if kind == 'join' and target is not None
                            else target, depth) for kind, label, target, depth in decision.events)
            result[owner, ordinals[decision.head]] = (decision.size, failure, heads[decision.head], checks, events)
    return result


def candidate_sizes(functions, tables):
    """Return the size, originating unsuitable instruction and source address of each candidate."""
    return {key: (size, failure.instruction if failure else None, source)
            for key, (size, failure, source, _, _) in candidate_screening(functions, tables).items()}


def observe_conversion(machine, image, tool, *, expected=None):
    """Track the installed head blocks into final writer order."""
    _, end = pass_range()
    capture = original = lowered = None
    heads = []
    screening = observe_native_screening(machine, image)

    def remember(functions):
        nonlocal capture, original
        capture = EarlyBlocks(machine, image)
        original = functions
        return dict(functions=len(functions))

    report = observe_regions(machine, image, tool, inspect_input=remember,
                             admission_details=True, compare=tool is not None)

    def snapshot():
        capture.register_blocks()
        return decoded(capture.snapshot(), capture.preserve_nops)

    def find(functions, owner, label):
        return next((b for b in functions[owner][0].blocks if b.label == label), None)

    def opcodes(block):
        return [row.opcode for row in block.code] if block is not None else None

    def observe(vm, pc, size, site):
        nonlocal lowered
        if site == end:
            lowered = snapshot()
            native = {(row['function_rva'], row['head_ordinal']): row for row in report['regions']}
            assert list(native) == list(screening)
            outcomes = Counter()
            for key, row in native.items():
                observed = screening[key]
                assert (row['head_rva'], row['size']) == (observed['head_rva'], observed['size']), key
                failure = observed['failure']
                outcome = failure.kind if failure else 'size'
                outcomes[outcome] += 1
                row.update(screening_outcome=outcome, screening_rejection=failure.instruction if failure else None)
                if failure is not None and failure.head_ordinal is not None:
                    row['screening_head_ordinal'] = failure.head_ordinal
            report['screening_outcomes'] = dict(sorted(outcomes.items()))
            report['screening_instructions_checked'] = sum(len(row['checked']) for row in screening.values())
            events = Counter(event[0] for row in screening.values() for event in row['events'])
            report['screening_events'] = dict(sorted(events.items()))
            transcript = [(key, row['events'], row['checked']) for key, row in screening.items()]
            report['screening_trace_sha256'] = z.sha(json.dumps(transcript, separators=(',', ':')).encode())
            if expected is not None:
                assert native.keys() == expected.keys(), (
                    native.keys() - expected.keys(), expected.keys() - native.keys())
                for key, row in native.items():
                    size, failure, source, checks, events = expected[key]
                    observed = screening[key]
                    assert (observed['size'], observed['failure']) == (size, failure), (key, row, expected[key])
                    assert tuple(observed['checked']) == checks, (key, observed['checked'], checks)
                    assert tuple(observed['events']) == events, (key, observed['events'], events)
                    row['source_branch_rva'] = source
                report['portable_admissions_compared'] = len(expected)
            return

        final = snapshot()
        installed = [row for row in report['regions'] if row['installed']]
        for row in installed:
            owner, head = row['function_rva'], row['head_ordinal']
            initial_block = find(original, owner, head)
            after_block = find(lowered, owner, head)
            layout = final[owner][0].layout
            covering = [other['head_ordinal'] for other in installed
                        if other is not row and other['function_rva'] == owner
                        and head in other['member_ordinals'] and other['head_ordinal'] in layout]
            if head in layout:
                placed = head
            else:
                placed, = covering
            converted_block = find(lowered, owner, placed)
            final_block = find(final, owner, placed)
            assert any(op in JCC for op in opcodes(initial_block))
            before_layout = opcodes(converted_block)
            writer_code = opcodes(final_block)
            for code in (before_layout, writer_code):
                assert not any(op in JCC for op in code)
                assert any(op.startswith(('CMOV', 'SETCC')) for op in code)
            assert [op for op in before_layout if not op.startswith('JMP')] == [
                op for op in writer_code if not op.startswith('JMP')]
            heads.append(dict(function_rva=owner, head_ordinal=head, source_head_rva=row['head_rva'],
                              after_conversion=opcodes(after_block), writer_block_ordinal=placed,
                              writer_block_index=layout.index(placed), writer_opcodes=writer_code,
                              emitted_as_own_head=placed == head))

    machine.watch((end, DISPATCH_RETURN), observe)
    return report, heads


def selection_summary(conversion, heads):
    regions = conversion['regions']
    sized = [row for row in regions if row['size'] is not None]
    staged = [row for row in regions if row['stages']]
    assert staged == [row for row in sized if mp.region_fits(*row['size'])]
    installed = conversion['installed']
    assert len(heads) == installed
    separate_heads = sum(row['emitted_as_own_head'] for row in heads)
    exercised_heads = sum(row['emitted_as_own_head'] and bool(row['workload_visits']) for row in heads)
    return dict(admissions=len(regions), reached_size=len(sized), entered_stages=len(staged), installed=installed,
                rejected_at_size=len(sized) - len(staged),
                rejected_at_stack=sum(row.get('stack_accepted') is False for row in staged),
                rejected_at_lowering=sum(row.get('lowered') is False for row in staged),
                emitted_as_own_head=separate_heads, emitted_with_containing_region=installed - separate_heads,
                emitted_heads_exercised=exercised_heads)


def exercise_linked(raw, loaded, linked, output_rva, ranges, expected_cases):
    """Run the twelve compression/round-trip cases with selected entries redirected to the linked image."""
    guest = ZlibMachine(raw, loaded, linked=linked, output_rva=output_rva)

    def redirect(vm, pc, size, destination):
        vm.reg_write(x.UC_X86_REG_RIP, destination)

    for rva, (hot, _) in ranges.items():
        if hot[0] < hot[1]:
            entry = loaded + rva
            guest.vm.hook_add(UC_HOOK_CODE, redirect, guest.output + hot[0], begin=entry, end=entry)
    try:
        cases = exercise_workload(guest)
    except (AssertionError, UcError, zlib.error) as error:
        frame = traceback.extract_tb(error.__traceback__)[-1]
        return dict(matches_source=False, error=repr(error), operation=frame.line), guest.translated_visits
    assert guest.translated_visits
    return dict(matches_source=cases == expected_cases, cases=cases,
                distinct_instruction_addresses=len(guest.translated_visits),
                instruction_visits=sum(guest.translated_visits.values())), guest.translated_visits


def record_placement(heads, positions, ranges, visits):
    for row in heads:
        owner = row['function_rva']
        key = owner, row['writer_block_index']
        offset = positions[key]
        assert any(span is not None and span[0] <= offset < span[1] for span in ranges[owner])
        row.update(image_offset=offset, workload_visits=visits[offset])


def absolute_fields(linked, external, loaded):
    fields = [[position, target] for kind, _, _, target, _, position, _ in external if kind == 0]
    assert len(fields) == 14
    normalized = bytearray(linked)
    for position, target in fields:
        assert struct.unpack_from('<Q', normalized, position) == (loaded + target,)
        struct.pack_into('<Q', normalized, position, target)
    return dict(address_fields=fields, rebased_to_zero_sha256=z.sha(normalized))


def replay_original(inputs, wire, loaded, expected_cases):
    image, module, raw, section, decoded_source = inputs
    machine, discovery, _ = z.initialize_compiler(image, module, raw, section, wire, decoded_source, loaded)
    machine.reuse_heap_blocks = True
    conversion, heads = observe_conversion(machine, image, None)
    machine.run(DISPATCH_START, DISPATCH_RETURN)
    context, = machine.get(writer.FRAME+0x820, 'Q')
    functions = writer.binary_functions(machine, context)
    _, ranks = writer.layout_fields(machine, functions)
    capacity = (section.Misc_VirtualSize + 4095) & -4096
    machine.vm.mem_map(machine.output, capacity, UC_PROT_READ | UC_PROT_WRITE)
    machine.run(DISPATCH_RETURN, writer.WRITER_RETURN)
    meta = machine.output_metadata
    lo, hi = writer.vector_bounds(machine, meta+0x20, 1)
    assert 0 < hi - lo <= capacity
    body = bytes(machine.vm.mem_read(lo, hi-lo))
    records = writer.function_records(machine, meta, len(body), ranks)
    layout, shape = writer.relocation_rows(machine, meta, 0xf0)
    external, fixups = writer.relocation_rows(machine, meta, 0xd8)
    additional, _ = writer.relocation_rows(machine, meta, 0xc0)
    assert not additional
    linked = writer.relocate(machine, meta, body, layout, external)
    output_rva = machine.output - loaded
    tables = writer.compare_table_output(module, discovery['compiler'], writer.bound_table_symbols(machine, functions),
                                         records['rows'], body, linked, layout, external, output_rva)
    positions, _ = native_blocks(machine, functions)
    ranges = {r[0]: ((r[3], r[4]), (r[5], r[6]) if r[5] < r[6] else None) for r in records['rows']}
    workload, visits = exercise_linked(raw, loaded, linked, output_rva, ranges, expected_cases)
    record_placement(heads, positions, ranges, visits)
    try:
        exports = execute_translated_exports(raw, loaded, linked, output_rva, ranges)
    except (AssertionError, UcError, zlib.error) as error:
        exports = dict(error=repr(error), operation=traceback.extract_tb(error.__traceback__)[-1].line)
    else:
        assert sum(exports['cases'].values()) == 219
    relocations = dict(layout=shape, external=fixups)
    absolute = absolute_fields(linked, external, loaded)
    return dict(conversion=conversion, selection=selection_summary(conversion, heads), surviving_rewrites=heads,
                output_bytes=len(body), output_rva=output_rva, records=records, switch_output=tables,
                relocations=relocations, unlinked_sha256=z.sha(body), linked_sha256=z.sha(linked),
                absolute_references=absolute, workload=workload, execution=exports)


def compare_images(inputs, wire, loaded, expected_cases, tool):
    image, _, raw = inputs[:3]
    placement = {}
    expected = None

    def capture_conversion_input(functions):
        nonlocal expected
        expected = candidate_screening(functions, branch_conversion_tables(tool))

    def inspect(machine, built, ranges):
        machine.reuse_heap_blocks = True
        assert expected is not None
        conversion, heads = observe_conversion(machine, image, tool, expected=expected)
        workload, visits = exercise_linked(raw, loaded, built[-1], machine.output-loaded, ranges, expected_cases)
        placement.update(positions=built[2], ranges=ranges, visits=visits)
        return dict(workload=workload, conversion=conversion, surviving_rewrites=heads,
                    absolute_references=absolute_fields(built[-1], built[5], loaded))

    result = compare_run(*inputs, wire, loaded, tool, inspect=inspect,
                         observe_conversion_input=capture_conversion_input)
    heads = result['surviving_rewrites']
    record_placement(heads, **placement)
    summary = selection_summary(result['conversion'], heads)
    assert summary['installed'] == result['decisions']['misprediction_regions']
    assert summary['admissions'] == result['conversion']['portable_admissions_compared']
    assert result['fragment_ranges_compared'] == result['conversion']['compared_functions'] == 36
    assert sum(result['execution']['cases'].values()) == 219
    return dict(selection=summary, **result)


def audit(dll, library, *, native_only=False, zero_miss=False):
    inputs = z.program_inputs(dll, library)
    _, module, raw, _, _ = inputs
    measured, profile, wire = measured_profile(module, raw, zero_miss=zero_miss)
    expected_cases = measured['cases']
    placements, findings = [], []
    selection_keys = ('admissions', 'reached_size', 'entered_stages', 'installed', 'emitted_as_own_head',
                      'emitted_with_containing_region')
    expected_selection = (0, 0, 0, 0, 0, 0) if zero_miss else (292, 42, 26, 18, 17, 1)
    with TemporaryDirectory() as directory:
        if not native_only:
            tool = build_encoder(Path(directory))
            version = subprocess.check_output([tool, '--version'], text=True).strip()
            assert version == '19.1.7'
        runs = []
        for loaded in z.BASES:
            assert exercise_workload(ZlibMachine(raw, loaded)) == expected_cases
            if native_only:
                result = replay_original(inputs, wire, loaded, expected_cases)
            else:
                result = compare_images(inputs, wire, loaded, expected_cases, tool)
            assert tuple(result['selection'][k] for k in selection_keys) == expected_selection
            if not result['workload']['matches_source']:
                findings.append(dict(load_address=loaded, check='compression_and_round_trip',
                                     result=result['workload']))
            if 'error' in result['execution']:
                findings.append(dict(load_address=loaded, check='exports', result=result['execution']))
            placements.append(dict(loaded=loaded, sha256=result.pop('linked_sha256')))
            runs.append(result)
            gc.collect()
    if not findings:
        assert runs[0] == runs[1]
    assert placements[0]['sha256'] != placements[1]['sha256']
    scope = [
        'The source PE executes the same twelve workload cases used to produce the measured profiles.',
        'The BTF0 repeats observed taken and interval counts 4096 times. '
        + ('This control uses zero misses.' if zero_miss else
           'Imposed misses are capped by each conditional branch’s scaled taken count.'),
        'The linked image executes the measured workload and the additional public export cases at both placements. '
        'The observed conversion code is tracked through dispatch and into the writer.',
        'The original compiler reports the route to the screening decision and traces cached decisions to their '
        'originating instruction when available.',
    ]
    receipt = dict(dll_sha256=z.REFERENCE_SHA256, module=z.MODULE, module_sha256=z.MODULE_SHA256,
                   load_addresses=z.BASES, measured_workload=measured, profile=profile,
                   result=runs[0], linked_images=placements, original_only=native_only, findings=findings, scope=scope)
    if findings:
        receipt['results_by_load_address'] = dict(zip(z.BASES, runs, strict=True))
    if not native_only:
        receipt['llvm_version'] = version
        scope.append('The portable compiler builds from the source PE and BTF0 before the original compiler '
                     'is initialized. Original pass shapes, layout fields, symbolic instructions, ordered fixups '
                     'and the entire linked and unlinked buffers are compared.')
        scope.append('For every admitted branch, the PE-derived graph predicts the function, block ordinal '
                     'and region size observed in the original compiler. The audit compares the original ordered '
                     'region walk, instruction verdicts, structural denials and cached screening decisions.')
    return receipt


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--native-only', action='store_true', help='write and exercise the original linked images')
    cli.add_argument('--zero-miss', action='store_true', help='use the same measured counts with zero misses')
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / z.MODULE_SHA256[:16] / z.MODULE
    receipt = audit(args.dll, library, native_only=args.native_only, zero_miss=args.zero_miss)
    args.out.write_text(json.dumps(receipt, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
