"""Trace full native dependency scoring across decoded functions that survive inlining."""

import argparse
from collections import Counter
from contextlib import contextmanager
import gc
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, x86_const as x86

from ibot.reference.false_dependencies import (
    false_dependency_instruction_ordinals, false_dependency_postdominators, replace_scalar_merge_source,
    restore_vector_lanes, scalar_merge_source,
)
from ibot.reference.x86_shortening import Instruction
from . import audit_intel_converted_loop_dependencies as dep
from . import audit_intel_false_dep_callee_graph as graph
from . import audit_intel_false_dep_callee_pipeline as pipeline
from . import audit_intel_false_dep_postdominators as postdom
from .audit_intel_competing_scalar_fragments import NAMES
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_false_dep_scalar_merge import XMM15, register_class
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER
from .audit_intel_icp_jump_validation import BC
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_profiled_scalar_merge import PAIRS
from .audit_intel_split_call_admission import live_slots, read_record
from .audit_intel_split_direct_call_image import prepare_call
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import VTABLE, map_ranges


MARKER_LOOKUP, MARKER_RESULT, READ_RESULT = 0x3742C0, 0x3742C5, 0x36CD79
CANDIDATE_RESULT, COMPARE_TRIAL = 0x36CE8C, 0x36D08B
RANGES = {
    "find_outgoing_marker_and_check_loop_predecessors": (0x37427F, 0x3742CD),
    "return_from_read_collection": (READ_RESULT, 0x36CD8B),
    "classify_each_instruction_on_selected_cycle": (0x36CE65, 0x36CE97),
    "compare_trial_and_call_recovery": (0x36D079, 0x36D0D0),
}
MOVES = {"R8": bytes.fromhex("4d89c0"), "R9": bytes.fromhex("4d89c9")}


@contextmanager
def postdominator_services(probe):
    vm, image = probe.machine, probe.image
    code = [span for module in (graph, postdom, pipeline) for span in module.RANGES.values()]
    map_ranges(vm, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    tables = (*((table, 5) for table in postdom.VISITOR_TABLES), (pipeline.POSTDOM_VTABLE, 1))
    data = [(0x1753EF8, 0x1753F04), *((table, table + 8 * count) for table, count in tables)]
    map_ranges(vm, image, data, UC_PROT_READ, reuse_pages=True)
    for table, count in tables:
        methods = struct.unpack(f"<{count}Q", read_rva(image, table, 8 * count))
        probe.put(table, f"{count}Q", *(method - image.OPTIONAL_HEADER.ImageBase for method in methods))
    probe.put(VTABLE + 0x5C0, "Q", postdom.EH_TEST)
    probe.annotations = set()

    def service(vm, site, size, data):
        method = getattr(postdom.InstructionPostdominatorProbe, postdom.SHIMS[site])
        method(probe, vm, site, size, data)

    hooks = []
    try:
        for site in postdom.SHIMS:
            original = bytes(vm.mem_read(site, 1))
            vm.mem_write(site, b"\xc3")
            hooks.append((site, original, vm.hook_add(UC_HOOK_CODE, service, begin=site, end=site)))
        vm.ctl_flush_tb()
        yield
    finally:
        for site, original, hook in hooks:
            vm.hook_del(hook)
            vm.mem_write(site, original)
        vm.ctl_flush_tb()


def postdominator_masks(probe, analysis, blocks, layout):
    size, = probe.get(analysis + 0x80, "Q")
    assert size == sum(len(layout[b]) for b in blocks) == len(probe.annotations)
    groups, successors, active, observed = [], [], set(), []
    for i, block in enumerate(blocks):
        successors.append([blocks.index(b) for b in probe.pointer_vector(block + 0x28)])
        if probe.get(block + 0xC1, "B")[0]:
            active.add(i)
        groups.append(tuple(range(len(observed), len(observed) + len(layout[block]))))
        for row in layout[block]:
            kind, tagged = probe.instruction(row)[3][-1]
            owner = tagged & ((1 << 56) - 1)
            assert kind == IMMEDIATE and tagged >> 56 == graph.POSTDOM_TAG and owner in probe.annotations
            observed.append(postdom.InstructionPostdominatorProbe.bitmask(probe, owner + 8, size))
    _, expected = false_dependency_postdominators(groups, successors, active, set())
    assert observed == [expected[i] for i in range(size)]
    return observed


def block_rows(probe, blocks):
    # Intel can leave an empty annotation marker after removing the postdominator payload.
    def row(pc):
        inst = Instruction(*probe.instruction(pc))
        if inst.operands[-1:] == ((MARKER, 0),):
            return inst._replace(operands=inst.operands[:-1])
        return inst

    return {b: tuple(row(pc) for pc in range(*probe.get(b, "2Q"), 32)) for b in blocks}


def inspect_region(probe, state, owner, members, callee, layout, names, positions):
    site, = live_slots(probe, state + 0x50, 16)
    call, target = probe.get(site, "2Q")
    assert target == owner and probe.instruction(call)[0] == "CALL64pcrel32"
    caller_block, = (b for b in members if call in layout[b])
    record = read_record(probe, state + 0x38, owner, caller_block, call)
    owned = {probe.get(slot, "Q")[0] for slot in live_slots(probe, state + 8, 8)}
    assert owned == set(members) | set(callee)
    marks = [probe.get(slot, "Q")[0] for slot in live_slots(probe, state + 0x20, 8)]
    assert set(marks) == set(probe.pointer_vector(members[0] + 0x18)).intersection(members)
    slots = live_slots(probe, state + 0x68, 16)
    ordinals = dict(probe.get(slot, "QI") for slot in slots)
    expected = false_dependency_instruction_ordinals(dep.index.ANCHOR, (layout[b] for b in members),
                                                    ([layout[b] for b in callee],))
    assert ordinals == expected
    indexed = [(ordinal, *positions[pc]) for pc, ordinal in sorted(ordinals.items(), key=lambda item: item[1])
               if pc != dep.index.ANCHOR]
    return dict(owned_blocks=sorted(names[b] for b in owned), loop_predecessors=sorted(names[b] for b in marks),
                indexed=indexed, call_record=record)


def analyze(probe, backedges):
    vm = probe.machine
    callee_fn = probe.functions[CALLEE]
    callee = probe.vector(callee_fn + 0x3E0)
    caller = probe.vector(probe.functions[CALLER] + 0x3E0)
    names = {b: (NAMES[fn], probe.get(b + 0x80, "I")[0]) for fn, blocks in ((CALLEE, callee), (CALLER, caller))
             for b in blocks}
    layout = {b: tuple(range(*probe.get(b, "2Q"), 32)) for b in names}
    positions = {pc: (*names[b], row[2] - fn, row[0]) for fn, blocks in ((CALLEE, callee), (CALLER, caller))
                 for b in blocks for pc in layout[b] for row in (probe.instruction(pc),)}
    run = dep.dispatch.run_dispatch(probe, probe.image, BC, probe.functions)
    (first, empty), (second, (root,)) = run["forests"]
    assert (first, empty, second) == (CALLEE, [], CALLER) and root["counts"] == (backedges, 90_000, 0)
    members = [caller[i] for i in root["members"]]
    report = dict(loop_blocks=[names[b] for b in members], loop_counts=root["counts"],
                  entered_graph=bool(run["reached_graph"]), postdominators=[], region=None, stages=[],
                  stack_flow=None, definitions=None, outgoing_marker=None, marker_accepted=None, read_complete=None,
                  scores=[], candidates=[], score_gate=None, changed=None)
    if not run["reached_graph"]:
        return report
    assert vm.reg_read(x86.UC_X86_REG_RIP) == dep.GRAPH
    dep.prepare_worker(probe)

    def trace(vm, site, _size, _data):
        rsp = vm.reg_read(x86.UC_X86_REG_RSP)
        rax = vm.reg_read(x86.UC_X86_REG_RAX)
        if site in dep.STAGES:
            report["stages"].append(dep.STAGES[site])
        if site == graph.POSTDOM_READY:
            report["postdominators"] = postdominator_masks(probe, rax, callee, layout)
        elif site == dep.OPTIMIZE:
            state = vm.reg_read(x86.UC_X86_REG_RCX)
            report["region"] = inspect_region(probe, state, callee_fn, members, callee, layout, names, positions)
        elif site in (dep.STACK_SOLVED, 0x36CCB1):
            address = vm.reg_read(x86.UC_X86_REG_RBP) - 0x50 if site == dep.STACK_SOLVED else vm.reg_read(x86.UC_X86_REG_RBX)
            iterations, complete = probe.get(address, "IB")
            report["stack_flow" if site == dep.STACK_SOLVED else "definitions"] = (iterations, bool(complete))
        elif site == MARKER_LOOKUP:
            report["outgoing_marker"] = names[vm.reg_read(x86.UC_X86_REG_RDX)]
        elif site in (MARKER_RESULT, READ_RESULT, dep.RETURNED):
            key = {MARKER_RESULT: "marker_accepted", READ_RESULT: "read_complete", dep.RETURNED: "changed"}[site]
            assert rax & 255 in (0, 1)
            report[key] = bool(rax & 255)
        elif site in (dep.pipeline.BASELINE, dep.pipeline.TRIAL):
            start, count = probe.get(vm.reg_read(x86.UC_X86_REG_RBP) - 0x40, "QI")
            path = []
            for i in range(count):
                block, pc = probe.get(start + 16 * i, "2Q")
                assert pc in layout[block]
                path.append(positions[pc])
            report["scores"].append(dict(stage="baseline" if site == dep.pipeline.BASELINE else "trial",
                                         complete=bool(rax & 255), path=path))
        elif site == CANDIDATE_RESULT:
            pc = vm.reg_read(x86.UC_X86_REG_R13)
            report["candidates"].append((positions[pc], bool(probe.get(rsp + 0x34, "B")[0])))
        elif site == COMPARE_TRIAL:
            state = vm.reg_read(x86.UC_X86_REG_RDI)
            report["score_gate"] = dict(baseline=probe.get(state + 0xA0, "I")[0],
                                        trial=probe.get(state + 0x148, "I")[0], bound=rax & 0xFFFFFFFF)

    sites = (*dep.STAGES, graph.POSTDOM_READY, dep.STACK_SOLVED, 0x36CCB1, MARKER_LOOKUP, MARKER_RESULT, READ_RESULT,
             dep.RETURNED, dep.pipeline.BASELINE, dep.pipeline.TRIAL, CANDIDATE_RESULT, COMPARE_TRIAL)
    with postdominator_services(probe):
        hooks = [vm.hook_add(UC_HOOK_CODE, trace, begin=site, end=site) for site in sites]
        try:
            vm.emu_start(dep.GRAPH, dep.dispatch.DONE, count=12_000_000)
        finally:
            for hook in hooks:
                vm.hook_del(hook)
    assert vm.reg_read(x86.UC_X86_REG_RIP) == dep.dispatch.DONE and report["changed"] is not None
    assert report["marker_accepted"] == (report["outgoing_marker"] in report["region"]["loop_predecessors"])
    return report


def score_case(image, decoder, regs, cs, condition, loop_jump, convert_in, move, *, backedges=10_000, entry=0,
               external=999_990, variant="sampled"):
    pair = bytes.fromhex(PAIRS[0][0])
    across = convert_in == "caller"
    prefix = (pair[:4] if across else b"") + MOVES[move]
    probe, raw, profile = prepare_call(image, decoder, regs, cs, condition, prefix, variant, external,
                                       entry=entry, backedges=backedges, callee_scalar=pair[4:] if across else pair,
                                       loop_jump=loop_jump)
    blocks = [b for owner in probe.functions.values() for b in probe.vector(owner + 0x3E0)]
    before = block_rows(probe, blocks)
    result = analyze(probe, backedges)
    after = block_rows(probe, blocks)
    entered = backedges >= 10_000 and entry == 0
    reads = entered and loop_jump == "before_call"
    rewrite = reads and move == "R8"
    assert result["entered_graph"] == entered and result["changed"] is (rewrite if entered else None)
    if entered:
        assert result["stack_flow"][1] and result["definitions"][1]
        assert result["marker_accepted"] == result["read_complete"] == reads
        assert result["outgoing_marker"][0] == ("caller" if reads else "callee")
    if reads:
        first, *trials = result["scores"]
        assert first["complete"] and first["stage"] == "baseline"
        a, b = first["path"]
        assert (a[0], b[0]) == ("callee", convert_in if rewrite else "caller")
        if rewrite:
            assert (a[-1], b[-1]) == ("VMULSSrr", "VCVTSI2SSrr")
            assert trials == [dict(stage="trial", complete=True, path=[])]
            assert result["score_gate"] == dict(baseline=2, trial=0, bound=170)
        else:
            assert a[-1] == b[-1] == "MOV64rr" and not trials and result["score_gate"] is None
        assert result["candidates"] == [(a, False), (b, rewrite)]
    else:
        assert not result["scores"] and not result["candidates"]
    if rewrite:
        block, index, original = next((block, i, row) for block, rows in before.items()
                                      for i, row in enumerate(rows) if row.opcode == "VCVTSI2SSrr")
        lane = scalar_merge_source(original.opcode)
        _, _, xmm = register_class(image)
        replacement = replace_scalar_merge_source(original, lane, XMM15)
        restore = restore_vector_lanes(regs["XMM2"], regs["XMM1"], lane.begin, lane.end, xmm)
        rows = before[block]
        before[block] = (*rows[:index], replacement, restore, *rows[index + 1:])
    assert after == before
    return probe, raw, dict(condition=condition, loop_jump=loop_jump, convert_in=convert_in, caller_move=move,
                            target_offset=entry, backedges=backedges, profile=variant, **profile, **result)


def audit(path):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert code[MARKER_LOOKUP].op_str == "0x36b4d0" and code[0x3742C7].op_str == "0x374806"
    assert code[COMPARE_TRIAL].op_str == "dword ptr [rdi + 0x148], eax"
    decoder = NativeX86Decoder(image)
    regs = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    cases, totals = [], Counter()
    matrix = product((4, 5), (None, "before_call", "after_call"), ("caller", "callee"), MOVES)
    for condition, jump, convert_in, move in matrix:
        _, _, case = score_case(image, decoder, regs, cs, condition, jump, convert_in, move)
        cases.append(case)
        totals.update(full_cases=1, region_indices=len(case["region"]["indexed"]),
                      postdominator_instructions=len(case["postdominators"]), failed_marker=not case["marker_accepted"],
                      baselines=bool(case["scores"]), uneditable_move_cycles=bool(case["scores"]) and not case["changed"],
                      rewrites=case["changed"], cross_function_rewrites=case["changed"] and convert_in == "caller")
        gc.collect()
    for condition, (backedges, entry) in product((4, 5), ((9_999, 0), (10_000, 6))):
        _, _, case = score_case(image, decoder, regs, cs, condition, "before_call", "caller", "R8",
                                backedges=backedges, entry=entry)
        assert not case["entered_graph"] and case["region"] is None
        cases.append(case)
        totals["admission_controls"] += 1
        gc.collect()
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, totals=dict(totals), cases=cases,
                fixtures=["unmodified decoded calls, independent entry at callee+6, and supplied branch counts",
                          "native postdominators, copied call/return graph, ordinal map, stack/definition solvers and scorer",
                          "supplied operand adapter, allocation, annotation-name and memory services",
                          "all instruction operands and source locations checked after the worker returns"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
