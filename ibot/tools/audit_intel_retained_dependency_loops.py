"""Trace the loop profile gate and direct-call checks on the original reordered solver functions."""

import argparse
from contextlib import contextmanager
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.decoded_dependency_loops import decoded_dependency_loops
from ibot.reference.false_dependencies import DEFAULT_OPTIONS, CalleeExit, false_dependency_callee_exit
from ibot.reference.inline_module import DirectTarget, TAIL_CALL_TAG, direct_call_target
from .audit_intel_false_dep_admission import CALL_FORM
from .audit_intel_false_dep_callee_admission import LOCK, UNLOCK
from .audit_intel_false_dep_loop_dispatch import run_dispatch
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_block_placement import compare as place_region
from .llvm19_mc import build_encoder


@contextmanager
def observe_calls(probe, owners):
    """Supply the Windows shared lock and observe the original callee checks."""
    vm = probe.machine
    by_owner = {owner: rva for rva, owner in owners.items()}
    base = probe.image.OPTIONAL_HEADER.ImageBase
    calls = []
    locked = False

    def site(vm, pc, _size, _data):
        nonlocal locked
        if pc in (LOCK, UNLOCK):
            assert vm.reg_read(reg.UC_X86_REG_RCX) == probe.context + 0x328 and locked == (pc == UNLOCK)
            locked = pc == LOCK
        elif pc == CALL_FORM:
            address = probe.instruction(vm.reg_read(reg.UC_X86_REG_R8))[2]
            calls.append(dict(site=address - base))
        elif pc == 0x376B66:
            resolved = vm.reg_read(reg.UC_X86_REG_RAX)
            calls[-1]['callee'] = by_owner[resolved] if resolved else None
        elif pc == 0x376CC1:
            if vm.reg_read(reg.UC_X86_REG_RAX) & 0xff:
                address = probe.instruction(vm.reg_read(reg.UC_X86_REG_R14))[2]
                calls[-1]['tail_exit'] = address - base
        else:
            assert pc == 0x376EC0
            calls[-1]['accepted'] = bool(vm.reg_read(reg.UC_X86_REG_RAX) & 0xff)

    saved = {pc: bytes(vm.mem_read(pc, 1)) for pc in (LOCK, UNLOCK)}
    for pc in saved:
        vm.mem_write(pc, b'\xc3')
    hooks = [vm.hook_add(UC_HOOK_CODE, site, begin=pc, end=pc)
             for pc in (*saved, CALL_FORM, 0x376B66, 0x376CC1, 0x376EC0)]
    try:
        yield calls
        assert not locked
    finally:
        for hook in hooks:
            vm.hook_del(hook)
        for pc, original in saved.items():
            vm.mem_write(pc, original)


def profile_fields(probe, owners):
    fields = {}
    for owner in owners.values():
        fields[owner + 0x1A8], = probe.get(owner + 0x1A8, 'Q')
        for block in probe.vector(owner + 0x3E0):
            fields[block + 0x98], = probe.get(block + 0x98, 'Q')
            start, count = probe.get(block + 0x38, 'QI')
            for slot in range(start, start + 16 * count, 16):
                fields[slot], fields[slot + 8] = probe.get(slot, '2Q')
    return fields


def repeated_profile(function, factor):
    blocks = tuple(replace(block, count=block.count * factor, successors=tuple(
        replace(edge, samples=edge.samples * factor, misses=edge.misses * factor) for edge in block.successors
    )) for block in function.blocks)
    return replace(function, blocks=blocks, count=function.count * factor)


def check_forests(observed, functions):
    expected_visits, expected_candidates = [], []
    expected_forests = []
    for rva, function in functions.items():
        ids = {b.label: i for i, b in enumerate(function.blocks)}
        analysis, candidates = decoded_dependency_loops(function)

        def tree(loop):
            header = ids[loop.blocks[0]]
            expected_visits.append((rva, header))
            return dict(header=header, members=[ids[b] for b in loop.blocks], counts=loop.counts,
                        children=[tree(c) for c in loop.children])

        expected_forests.append((rva, [tree(root) for root in analysis.roots]))
        expected_candidates.extend((rva, ids[c.blocks[0]], c.counts[0]) for c in candidates)
    # run_dispatch stops at the first accepted region when tracing the admission stage.
    stopped = bool(observed['reached_graph'])
    if stopped:
        assert len(observed['reached_graph']) == 1 and expected_candidates
        assert observed['reached_graph'][0] == expected_candidates[-1][:2]
    else:
        assert len(observed['forests']) == len(expected_forests) and len(observed['visited']) == len(expected_visits)
    assert observed['forests'] == expected_forests[:len(observed['forests'])]
    assert observed['visited'] == expected_visits[:len(observed['visited'])]
    assert observed['passed_profile'] == expected_candidates


def check_calls(calls, functions, base):
    targets = {rva: DirectTarget(rva) for rva in functions}
    rows = {row.location - base: row for fn in functions.values() for block in fn.blocks for row in block.code}
    for call in calls:
        target = direct_call_target(rows[call['site']], targets)
        assert target and target.function == call['callee']
        callee = functions[target.function]
        block = next(b for b in callee.blocks if annotation_value(b.code[-1], TAIL_CALL_TAG) is not None)
        assert block.code[-1].location - base == call['tail_exit']
        exit_kind = false_dependency_callee_exit(len(block.successors), has_instruction=True, returns=False, tail_call=True,
                                                indirect_branch=False, jump_table_address=0)
        assert exit_kind == CalleeExit.REJECT and not call['accepted']


def compare(image, encoder):
    placed = json.loads((EVIDENCE / 'retained-block-placement.json').read_bytes())
    cases = []

    def inspect(eighths, probe, owners, functions, graphs, placements, _source):
        functions = {rva: replace(fn, layout=tuple(fn.blocks[i].label for i in row['order']))
                     for (rva, fn), row in zip(functions.items(), placements, strict=True)}
        assert all(row['rva'] == rva for row, rva in zip(placements, functions, strict=True))
        before = {rva: probe.vector(owner + 0x410) for rva, owner in owners.items()}
        fields = profile_fields(probe, owners)
        positive_count = replace(DEFAULT_OPTIONS, min_execution_count=1)
        hottest = max(loop.counts[0] for fn in functions.values() for loop in decoded_dependency_loops(fn, positive_count).candidates)
        threshold = DEFAULT_OPTIONS.min_execution_count
        boundary = (threshold + hottest - 1) // hottest
        controls = []
        with observe_calls(probe, owners) as calls:
            natural = run_dispatch(probe, image, probe.context, owners)
            check_forests(natural, functions)
            assert not any(natural[k] for k in ('passed_profile', 'scanned', 'reached_graph')) and not calls
            for factor in (boundary - 1, boundary):
                for field, count in fields.items():
                    probe.put(field, 'Q', count * factor)
                repeated = {rva: repeated_profile(fn, factor) for rva, fn in functions.items()}
                observed = run_dispatch(probe, image, probe.context, owners)
                check_forests(observed, repeated)
                assert len(observed['passed_profile']) == int(factor == boundary)
                assert bool(observed['scanned']) == bool(observed['passed_profile'])
                check_calls(calls, functions, image.OPTIONAL_HEADER.ImageBase)
                controls.append(dict(repetitions=factor, largest_eligible_backedge_count=hottest * factor,
                                     passed_profile=observed['passed_profile'], scanned=observed['scanned'],
                                     calls=calls.copy(), reached_graph=observed['reached_graph']))
                calls.clear()
        for field, count in fields.items():
            probe.put(field, 'Q', count)
        for rva, owner in owners.items():
            assert probe.describe_graph(probe.vector(owner + 0x3E0), ()) == graphs[rva]
            assert probe.vector(owner + 0x410) == before[rva]
        cases.append(dict(eighths=eighths, natural=natural, controls=controls))

    previous = place_region(image, encoder, after_placement=inspect)
    assert json.loads(json.dumps(previous)) == placed
    return dict(sha256=REFERENCE_SHA256, min_backedges=DEFAULT_OPTIONS.min_execution_count, cases=cases,
                scope=['Original retained functions, measured counts and all default block orders from checkpoint 602',
                       'Controls repeat the measured counts after placement and keep instruction bytes and layout fixed',
                       'Admitted controls stop at the entry to dependency-graph construction'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[1])
    with TemporaryDirectory() as tmp:
        result = compare(image, build_encoder(Path(tmp)))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
