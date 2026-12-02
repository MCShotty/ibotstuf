"""Follow Intel's inlined, converted counting loop through its original dependency pass."""

import argparse
from collections import Counter
import gc
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.false_dependencies import DEFAULT_OPTIONS, false_dependency_instruction_ordinals
from . import (
    audit_intel_false_dep_admission as admission, audit_intel_false_dep_chain_components as components,
    audit_intel_false_dep_chain_score as chain, audit_intel_false_dep_chain_uses as uses,
    audit_intel_false_dep_dependency_flow as flow, audit_intel_false_dep_instruction_index as index,
    audit_intel_false_dep_lane_effects as lanes, audit_intel_false_dep_loop_dispatch as dispatch,
    audit_intel_false_dep_pipeline as pipeline, audit_intel_false_dep_recovery as recovery,
    audit_intel_false_dep_recovery_scan as recovery_scan,
    audit_intel_false_dep_predecessor_merge as predecessors, audit_intel_false_dep_region_graph as graph,
    audit_intel_false_dep_region_score as scoring, audit_intel_false_dep_register_reads as reads,
    audit_intel_false_dep_resource_seeds as seeds, audit_intel_false_dep_resource_writes as writes,
    audit_intel_false_dep_scalar_merge as scalar, audit_intel_false_dep_stack_flow as stack,
    audit_intel_false_dep_stack_offsets as offsets, audit_intel_false_dep_stack_references as references,
    audit_intel_false_dep_state_change as changes,
)
from .audit_intel_direct_call_profiles import CALLEE, CALLER, samples
from .audit_intel_icp_jump_validation import BC
from .audit_intel_inlined_call_emission import place_blocks
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profiled_mispredict_regions import FINISHED
from .audit_intel_profiled_region_conversion import DEFAULT_OPTIONS as CONVERSION_OPTIONS, ProfiledConversionProbe
from .audit_intel_profiled_region_image import finish_driver
from .audit_intel_profiled_stack_allocation import source_module
from .audit_intel_secondary_entry_profiles import MODULE_BASES
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import map_ranges


COPY, INDEX, OPTIMIZE, RETURNED = 0x36AA2E, 0x36AAB3, 0x36AABD, 0x36AAC2
EMPTY, GRAPH, STACK_TEST, STACK_REJECT = 0x37704D, admission.ACCEPT, 0x36F302, 0x36F316
STACK_SOLVED, STACK_RETURNED = 0x36F0B8, 0x36CB99
STAGES = {COPY: "copy_graph", INDEX: "index_instructions", OPTIMIZE: "optimize_region",
          0x36CB94: "collect_stack_references", 0x36CBEE: "seed_resources",
          0x36CCA5: "solve_definitions", 0x36CD74: "collect_reads", 0x36CDE8: "score_baseline",
          0x36CE86: "find_candidate", 0x36D05B: "score_trial", 0x36D0C7: "recover"}
RANGES = {
    "reject_empty_owned_block": (0x377035, 0x377053),
    "copy_cached_region_to_worker": (0x36AA22, 0x36AA33),
    "index_optimize_and_test_return": (INDEX, 0x36AADE),
    "test_stack_collection": (0x36CB94, 0x36CBA0),
    "require_supported_stack_reference": (0x36F2BC, 0x36F318),
}


def prepare_worker(probe):
    vm = probe.machine
    modules = (admission, graph, index, pipeline, stack, offsets, references, scoring, components,
               chain, uses, flow, reads, writes, seeds, recovery_scan, lanes, recovery, scalar, changes, predecessors)
    map_ranges(vm, probe.image, [r for module in modules for r in module.RANGES.values()],
               UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    bitmap, bits, _ = scalar.register_class(probe.image)
    map_ranges(vm, probe.image, (offsets.PUSH_TABLE, offsets.POP_TABLE, *references.TABLES,
                                *scalar.DATA, writes.EMPTY_PAIR, (scalar.CLASS_ROW, scalar.CLASS_ROW + 32),
                                (bitmap, bitmap + len(bits))), UC_PROT_READ, reuse_pages=True)
    probe.put(scalar.CLASS_ROW + 8, "Q", bitmap)
    # Intel's default initializers temporarily use this VM before the live worker resumes.
    saved = vm.context_save()
    for key, option in admission.OPTIONS.items():
        if not any(lo <= option.value <= hi for lo, hi, _ in vm.mem_regions()):
            vm.mem_map(option.value & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
        vm.emu_start(option.store, option.store + (10 if option.width == 4 else 7), count=1)
        assert probe.get(option.value, "I" if option.width == 4 else "B") == (getattr(DEFAULT_OPTIONS, key),)
    vm.context_restore(saved)
    # The dependency solver needs a larger allocation arena. All existing native objects stay live.
    probe.heap_base = probe.heap_cursor = 0x8800000
    probe.heap_size = 0x4000000
    vm.mem_map(probe.heap_base, probe.heap_size, UC_PROT_READ | UC_PROT_WRITE)
    for address in (0x281280, 0x281290):
        vm.mem_write(address, b"\xc3")
    vm.ctl_flush_tb()


def dependency_pass(probe):
    vm = probe.machine
    blocks = probe.vector(probe.functions[CALLER] + 0x3E0)
    ids = {b: probe.owned.index(b) for b in blocks}
    layout = {b: tuple(range(*probe.get(b, "2Q"), 32)) for b in blocks}
    positions = {p: (ids[b], i, probe.instruction(p)[0]) for b, rows in layout.items() for i, p in enumerate(rows)}
    scanned, empty = [], []

    def scan(vm, site, _size, _data):
        block = vm.reg_read(x86.UC_X86_REG_RDI)
        if site == EMPTY:
            if not layout[block]:
                empty.append(ids[block])
        else:
            position = positions[vm.reg_read(x86.UC_X86_REG_RBX)]
            assert position[0] == ids[block]
            scanned.append(position)

    hooks = [vm.hook_add(UC_HOOK_CODE, scan, begin=s, end=s) for s in (EMPTY, admission.SCAN)]
    dispatched = dispatch.run_dispatch(probe, probe.image, BC, probe.functions)
    for hook in hooks:
        vm.hook_del(hook)
    (first, forest), (second, (root,)) = dispatched["forests"]
    assert (first, forest, second) == (CALLEE, [], CALLER) and root["header"] == 0 and not root["children"]
    assert [ids[blocks[i]] for _, i in dispatched["scanned"]] == [p[0] for p in scanned]
    members = [blocks[i] for i in root["members"]]
    report = dict(loop_members=[ids[b] for b in members], loop_counts=root["counts"],
                  passed_backedge_gate=bool(dispatched["passed_profile"]), scanned=scanned, empty_owned_blocks=empty,
                  indexed=[], stages=[], scores=[], stack_flow=None, rejected_stack_instruction=None,
                  stack_references_accepted=None, changed=None)
    if not dispatched["reached_graph"]:
        return report

    assert vm.reg_read(x86.UC_X86_REG_RIP) == GRAPH
    prepare_worker(probe)
    expected = false_dependency_instruction_ordinals(index.ANCHOR, (layout[b] for b in members), ())
    stack_tests = []

    def trace(vm, site, _size, _data):
        if site in STAGES:
            report["stages"].append(STAGES[site])
        if site == OPTIMIZE:
            state = vm.reg_read(x86.UC_X86_REG_RCX)
            storage, length, deleted, capacity = probe.get(state + 0x68, "Q3I")
            entries = dict(probe.get(storage + 16 * i, "QI") for i in range(capacity))
            actual = {p: value for p, value in entries.items() if p not in graph.EMPTY_KEYS}
            assert actual == expected and length == len(actual) and deleted == 0
            report["indexed"] = [(ordinal, *positions[p]) for p, ordinal in sorted(actual.items(), key=lambda r: r[1])
                                 if p != index.ANCHOR]
        elif site == STACK_SOLVED:
            iterations, complete = probe.get(vm.reg_read(x86.UC_X86_REG_RBP) - 0x50, "IB")
            report["stack_flow"] = dict(iterations=iterations, complete=bool(complete))
        elif site == STACK_TEST:
            if probe.get(vm.reg_read(x86.UC_X86_REG_RSP) + 0x62, "B") == (0,):
                stack_tests.append(vm.reg_read(x86.UC_X86_REG_RDI))
        elif site == STACK_REJECT:
            row = vm.reg_read(x86.UC_X86_REG_RDI)
            assert stack_tests == [row]
            report["rejected_stack_instruction"] = positions[row]
        elif site in (STACK_RETURNED, RETURNED):
            key = "changed" if site == RETURNED else "stack_references_accepted"
            report[key] = bool(vm.reg_read(x86.UC_X86_REG_RAX) & 255)
        elif site in (pipeline.BASELINE, pipeline.TRIAL):
            start, length = probe.get(vm.reg_read(x86.UC_X86_REG_RBP) - 0x40, "QI")
            path = []
            for i in range(length):
                block, row = probe.get(start + 16 * i, "2Q")
                assert positions[row][0] == ids[block]
                path.append(positions[row])
            report["scores"].append(dict(stage="baseline" if site == pipeline.BASELINE else "trial",
                                         complete=bool(vm.reg_read(x86.UC_X86_REG_RAX) & 255), path=path))

    sites = (*STAGES, STACK_SOLVED, STACK_TEST, STACK_REJECT, STACK_RETURNED, RETURNED, pipeline.BASELINE, pipeline.TRIAL)
    hooks = [vm.hook_add(UC_HOOK_CODE, trace, begin=s, end=s) for s in sites]
    vm.emu_start(GRAPH, dispatch.DONE, count=12_000_000)
    assert vm.reg_read(x86.UC_X86_REG_RIP) == dispatch.DONE and report["changed"] is not None
    for hook in hooks:
        vm.hook_del(hook)
    return report


def counted_source(condition, join_bytes, loop_code, exit_code, *, call_prefix=b"", call_entry=0, loop_jump=None):
    source, call_at = source_module(40, condition, "triangle")
    assert source[CALLEE][-1:] == source[CALLER][-1:] == b"\xc3"
    source[CALLEE] = source[CALLEE][:-1] + join_bytes + b"\xc3"
    prefix = source[CALLER][:call_at] + call_prefix
    suffix = source[CALLER][call_at + 5:]
    if loop_jump == "before_call":
        prefix += b"\xeb\x00"
    elif loop_jump == "after_call":
        suffix = b"\xeb\x00" + suffix
    elif loop_jump is not None:
        raise ValueError(f"Unknown jump position {loop_jump!r}")
    call_at = len(prefix)
    source[CALLER] = prefix + b"\xe8" + struct.pack("<i", CALLEE + call_entry - CALLER - call_at - 5) + suffix
    body = source[CALLER][:-1] + loop_code + bytes.fromhex("4983ea01")  # sub r10, 1
    exit_pc = len(body) + 2
    source[CALLER] = body + b"\x75" + struct.pack("b", -exit_pc) + exit_code + b"\xc3"
    return source, call_at, len(body), exit_pc


def counted_module(image, decoder, regs, disasm, condition, backedges, join_bytes, control, *,
                   sampled_misses=22_224, exit_nops=0, loop_code=b"", exit_code=b"", remove_nops=False,
                   caller_entries=90_000, call_prefix=b""):
    source, call_at, branch_pc, exit_pc = counted_source(condition, join_bytes, loop_code, exit_code + b"\x90" * exit_nops,
                                                         call_prefix=call_prefix)
    probe = ProfiledConversionProbe(image)
    probe.build_module(decoder, regs, disasm, source, call_at, 0, (), caller_heads=(exit_pc,))
    records = samples(call_at, 0, "missing", 200_000, caller_entries, (200_000, sampled_misses))
    rva = CALLER - MODULE_BASES[0]
    records.append((0, 0, rva + branch_pc, rva, backedges, 0))
    states, call_count = probe.apply_profile(source, call_at, records, False, remove_nops=remove_nops)
    caller = states[CALLER]
    assert call_count is None and caller["function_count"] == caller_entries
    assert caller["block_counts"] == [caller_entries + backedges, 0]
    assert caller["blocks"][0]["successors"] == [(0, backedges, 0), (exit_pc, 0, 0)]
    probe.inline(False)
    assert probe.clone_count == 1
    region = probe.regions(probe.functions[CALLER], 10, 2)
    if region["regions"]:
        assert region["regions"] == 1 and region["stage_blocks"] == [3] and region["endpoints"] == [0, 4]
        converted = probe.run_conversion("triangle", condition, control, head_prefix=("SUB64ri8", "MOV64rr", "CMP64rr"))
        cleanup = finish_driver(probe, converted)
    else:
        assert sampled_misses == 0 and not region["stage_blocks"]
        probe.setup_conversion(dry_run=control == "dry_run", stack_limit=CONVERSION_OPTIONS.max_stack_instructions)
        converted = dict(selected_for_rewrite=False, installed=False)
        cleanup = finish_driver(probe, converted, start=FINISHED)
        assert not probe.steps
    orders = {fn: place_blocks(probe, owner)[0] for fn, owner in probe.functions.items()}
    info = dict(condition=condition, backedges=backedges, caller_bytes=source[CALLER].hex(),
                callee_bytes=source[CALLEE].hex(), function_entries=caller["function_count"],
                head_count=caller["block_counts"][0], conversion_installed=converted["installed"],
                retired=cleanup["retired"], caller_layout=[cleanup["surviving"][i] for i in orders[CALLER]])
    if remove_nops:
        info["early_nop_removal"] = {name: states[fn]["early_nop_removal"] for fn, name in ((CALLEE, "callee"), (CALLER, "caller"))}
        info["conversion_head"] = converted.get("head", [])
    return probe, info


def compare(image, decoder, regs, disasm, condition, backedges, join, control):
    probe, info = counted_module(image, decoder, regs, disasm, condition, backedges, join, control)

    def snapshot():
        return [probe.describe_graph(probe.vector(owner + 0x3E0), (probe.call_symbol,)) for owner in probe.functions.values()]

    before = snapshot()
    result = dependency_pass(probe)
    assert snapshot() == before and result["loop_counts"] == (backedges, 90_000, 0)
    hot, installed = backedges >= 10_000, info["conversion_installed"]
    assert result["passed_backedge_gate"] == hot and bool(result["scanned"]) == hot
    assert result["empty_owned_blocks"] == ([4] if hot and not join else [])
    if hot and join:
        assert result["changed"] is False and result["stack_flow"]["complete"]
        assert result["stack_references_accepted"] == (not installed)
        stages = list(STAGES.values())
        assert result["stages"] == stages[:4 if installed else 8]
        assert result["rejected_stack_instruction"] == ((0, 3, "LEA64r") if installed else None)
        if installed:
            lea = probe.read_block_code(probe.owned[0])[3]
            rsp = regs["RSP"]
            assert lea.operands == ((1, rsp), (1, rsp), (2, 1), (1, 0), (2, -24), (1, 0))
        assert result["scores"] == ([] if installed else [dict(stage="baseline", complete=True, path=[])])
        assert len(result["indexed"]) == len(result["scanned"])
        assert [p[1:] for p in result["indexed"]] == result["scanned"]
    else:
        assert not result["stages"] and not result["indexed"] and result["changed"] is None
    return dict(**info, **result)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    insns, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, target in ((EMPTY, admission.REJECT), (COPY, graph.COPY_STATE), (INDEX, index.INDEX),
                         (OPTIMIZE, pipeline.OPTIMIZE), (STACK_TEST, STACK_REJECT)):
        assert insns[site].op_str == hex(target)
    decoder, regs = NativeX86Decoder(image), {n: i for i, n in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    cases = []
    for condition, backedges, join, control in product((4, 5), (9_999, 10_000, 10_001), (b"", b"\x90"),
                                                      ("default", "dry_run")):
        cases.append(compare(image, decoder, regs, cs, condition, backedges, join, control))
        gc.collect()
    totals = Counter(cases=len(cases))
    for case in cases:
        totals.update(installed=case["conversion_installed"], below_threshold=not case["passed_backedge_gate"],
                      empty_block_rejections=bool(case["empty_owned_blocks"]), indexed_loops=bool(case["indexed"]),
                      indexed_instructions=len(case["indexed"]), rejected_stack_accesses=bool(case["rejected_stack_instruction"]),
                      completed_baselines=bool(case["scores"]), rewrites=bool(case["changed"]))
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, totals=dict(totals), cases=cases,
                fixtures=["two x64 function bodies with supplied symbols and synthetic BTF0 branch counts",
                          "original decoder with an operand adapter and original profile, inlining, conversion and layout workers",
                          "original dependency pass on the same live objects through its final diagnostic boundary",
                          "emulated allocator, container support and byte-copy services"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
