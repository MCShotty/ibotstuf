"""Follow a retained direct call from native profile admission into the dependency graph builder."""

import argparse
from collections import Counter
import gc
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE, x86_const as x86

from . import audit_intel_false_dep_admission as admission
from . import audit_intel_false_dep_callee_admission as callee
from . import audit_intel_false_dep_loop_dispatch as dispatch
from .audit_intel_competing_scalar_fragments import padding
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_icp_jump_validation import BC
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_split_direct_call_image import prepare_call
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases


LOOKUP, RESOLVED, LOOP_RANGE, INSERT = 0x376B61, 0x376B69, 0x376BAF, 0x376E02


def live_slots(probe, table, stride):
    begin, used, deleted, capacity = probe.get(table, "Q3I")
    slots = [slot for slot in range(begin, begin + capacity * stride, stride)
             if probe.get(slot, "Q")[0] not in callee.EMPTY_KEYS]
    assert len(slots) == used and deleted == 0
    return slots


def read_record(probe, table, owner, caller_head, call):
    records = live_slots(probe, table, 0x48)
    if not records:
        return None
    slot, = records
    assert probe.get(slot, "3Q") == (owner, caller_head, call)
    return_slot, = live_slots(probe, slot + 0x18, 16)
    block, row = probe.get(return_slot, "2Q")
    assert block in probe.vector(owner + 0x3E0) and row in range(*probe.get(block, "2Q"), 32)
    opcode, _, pc, _ = probe.instruction(row)
    assert opcode == "RET64" and not live_slots(probe, slot + 0x30, 8)
    return dict(caller_block_offset=probe.get(caller_head + 0x80, "I")[0],
                call_offset=probe.instruction(call)[2] - CALLER, return_block_offset=probe.get(block + 0x80, "I")[0],
                return_offset=pc - CALLEE, return_opcode=opcode, nonreturning_blocks=[])


def compare(image, decoder, regs, cs, condition, entry, backedges, prefix, variant):
    probe, raw, profile = prepare_call(image, decoder, regs, cs, condition, prefix, variant, 999_990,
                                       entry=entry, backedges=backedges)
    vm = probe.machine
    owner, caller = probe.functions[CALLEE], probe.functions[CALLER]
    head = probe.vector(caller + 0x3E0)[0]
    call = probe.find_call(caller, CALLER + profile["source_call_offset"])
    head_rows = list(range(*probe.get(head, "2Q"), 32))
    assert call in head_rows and probe.read_count() == (17 if variant == "sampled" else None)
    events, scanned = [], []
    result = dict(ordinal=None, callee_roots=None, helper_result=None, record=None)
    records = None

    def trace(vm, site, _size, _data):
        nonlocal records
        if site == admission.SCAN:
            assert vm.reg_read(x86.UC_X86_REG_RDI) == head
            scanned.append(vm.reg_read(x86.UC_X86_REG_RBX))
        elif site == admission.CALL_FORM:
            assert probe.get(vm.reg_read(x86.UC_X86_REG_RCX), "Q") == (BC,)
            assert (vm.reg_read(x86.UC_X86_REG_RDX), vm.reg_read(x86.UC_X86_REG_R8)) == (head, call)
            records = vm.reg_read(x86.UC_X86_REG_R9)
            assert not live_slots(probe, records, 0x48)
            events.append("inspect_call")
        elif site == LOOKUP:
            assert (vm.reg_read(x86.UC_X86_REG_RCX), vm.reg_read(x86.UC_X86_REG_RDX)) == (BC, probe.call_symbol)
            assert vm.reg_read(x86.UC_X86_REG_R8) == vm.reg_read(x86.UC_X86_REG_RSP) + 0x58
            events.append("lookup_symbol")
        elif site == RESOLVED:
            assert vm.reg_read(x86.UC_X86_REG_RAX) == owner
            result["ordinal"], = probe.get(vm.reg_read(x86.UC_X86_REG_RSP) + 0x58, "I")
            events.append("resolved_owner")
        elif site == LOOP_RANGE:
            info = vm.reg_read(x86.UC_X86_REG_RCX)
            assert probe.get(owner + 0xA8, "Q") == (info,)
            begin, end = probe.get(info + 0x18, "2Q")
            assert begin == end
            result["callee_roots"] = 0
            events.append("inspect_callee_loops")
        elif site == INSERT:
            events.append("insert_callee")
        elif site == admission.RETURN_CALL:
            result["helper_result"] = bool(vm.reg_read(x86.UC_X86_REG_RAX) & 255)
            result["record"] = read_record(probe, records, owner, head, call)
            events.append("return")

    sites = (admission.SCAN, admission.CALL_FORM, LOOKUP, RESOLVED, LOOP_RANGE, INSERT, admission.RETURN_CALL)
    hooks = [vm.hook_add(UC_HOOK_CODE, trace, begin=s, end=s) for s in sites]
    try:
        run = dispatch.run_dispatch(probe, image, BC, probe.functions)
    finally:
        for hook in hooks:
            vm.hook_del(hook)
    start, end = callee.RANGES["resolve_callee_and_record_exits"]
    assert bytes(vm.mem_read(start, end - start)) == image.get_data(start, end - start)
    (first, empty), (second, (root,)) = run["forests"]
    assert (first, empty, second) == (CALLEE, [], CALLER)
    assert root == dict(header=0, members=[0], counts=(backedges, 90_000, 0), children=[])
    eligible = backedges >= 10_000
    accepted = eligible and entry == 0
    assert run["passed_profile"] == ([(CALLER, 0, backedges)] if eligible else [])
    assert run["reached_graph"] == ([(CALLER, 0)] if accepted else [])
    assert run["scanned"] == [(CALLER, 0)] * len(scanned)
    if eligible:
        expected = ["inspect_call", "lookup_symbol", "resolved_owner"]
        if accepted:
            expected += ["inspect_callee_loops", "insert_callee"]
        assert events == [*expected, "return"]
        assert result["ordinal"] == int(entry != 0) and result["helper_result"] is accepted
        assert scanned == (head_rows if accepted else head_rows[:head_rows.index(call) + 1])
    else:
        assert not events and not scanned
    if accepted:
        assert result["record"] == dict(caller_block_offset=0, call_offset=profile["source_call_offset"],
                                        return_block_offset=6, return_offset=len(raw[CALLEE]) - 1,
                                        return_opcode="RET64", nonreturning_blocks=[])
    else:
        assert result["record"] is None and result["callee_roots"] is None
    scan = [(probe.instruction(p)[2] - CALLER, probe.instruction(p)[0]) for p in scanned]
    return dict(condition=condition, target_offset=entry, backedges=backedges, prefix=prefix.hex(), profile=variant,
                **profile, loop_counts=root["counts"], passed_backedge_gate=eligible, scanned=scan, events=events,
                **result, reached_graph=bool(run["reached_graph"]))


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    native = callee.observe(dll, image)
    decoder = NativeX86Decoder(image)
    regs = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    cases, totals = [], Counter()
    for condition, entry, backedges, prefix, variant in product(
        (4, 5), (0, 6), (9_999, 10_000, 10_001), (b"\x90" * 3, padding(3)), ("missing", "sampled"),
    ):
        case = compare(image, decoder, regs, cs, condition, entry, backedges, prefix, variant)
        cases.append(case)
        totals.update(cases=1, below_gate=not case["passed_backedge_gate"], symbol_lookups=case["ordinal"] is not None,
                      primary_admitted=case["helper_result"] is True, secondary_rejected=case["helper_result"] is False,
                      recorded_returns=case["record"] is not None, graph_entries=case["reached_graph"],
                      calls_moved_by_cleanup=bool(case["removed_slots_before_call"]))
        gc.collect()
    return dict(sha256=REFERENCE_SHA256, ranges=native["ranges"], totals=dict(totals), cases=cases,
                fixtures=["two decoded functions and one registered secondary entry at callee offset six",
                          "native profile application, early NOP removal, inliner, region drivers and block ordering",
                          "native loop discovery through the first graph entry or the pass exit"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
