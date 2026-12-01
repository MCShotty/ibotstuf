"""Trace the original false-dependency pass from the function map to native natural-loop admission."""

import argparse
from collections import Counter
from contextlib import nullcontext
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.control_flow import Block, Edge, EdgeKind, Graph
from . import audit_intel_false_dep_admission as worker
from . import audit_intel_false_dep_callee_admission as callees
from . import audit_intel_loop_analysis as loops
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_icp_jump_validation import BC
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inlined_call_emission import place_blocks
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profiled_region_conversion import ProfiledConversionProbe
from .audit_intel_profiled_region_image import finish_driver
from .audit_intel_profiled_stack_allocation import source_module
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, map_ranges


PASS, ROOTS, CALL_ROOT, DONE = 0x36A890, 0x36A995, 0x36A9B8, 0x36ACC6
RANGES = {
    "discover_loops_in_every_function_and_dispatch_each_root": (PASS, 0x36A9D1),
    "advance_function_cursor_and_release_per_function_state": (0x36AC50, DONE),
    "destroy_empty_rewrite_table": (0x378260, 0x3782DF),
    "visit_children_test_header_counts_and_compare_backedge_count": (worker.ENTRY, worker.PROFILE),
}


def run_dispatch(probe, image, context, functions, *, process_regions=None):
    vm = probe.machine
    spans = (*loops.CODE, *worker.RANGES.values(), *callees.RANGES.values(), *RANGES.values(), (PASS, DONE + 1))
    map_ranges(vm, image, spans, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    map_ranges(vm, image, (*loops.DATA, callees.EMPTY_PAIR), UC_PROT_READ, reuse_pages=True)
    # The loop routines share pages with the allocation services supplied by both probe types.
    for address in (0x281280, 0x281290):
        vm.mem_write(address, b"\xc3")
    for table, slot, method in (*worker.METHODS, *callees.METHODS):
        probe.put(table + slot, "Q", method)
    threshold = worker.OPTIONS["min_execution_count"]
    if not any(lo <= threshold.value <= hi for lo, hi, _ in vm.mem_regions()):
        vm.mem_map(threshold.value & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
    vm.emu_start(threshold.store, threshold.store + 10, count=1)
    assert probe.get(threshold.value, "I") == (10_000,)

    discovered, forests, dispatched, visited, profiles, scans = [], [], [], [], [], []
    labels = {}
    for fn, owner in functions.items():
        first, count = probe.get(owner + 0x3E0, "QI")
        for i, block in enumerate(probe.get(first, f"{count}Q")):
            labels[block] = (fn, i)
    by_owner = {owner: fn for fn, owner in functions.items()}
    nodes = {}
    admitted = []

    def read_loop(node, parent=0):
        assert probe.get(node, "Q") == (parent,)
        begin, end = probe.get(node + 0x20, "2Q")
        members = [labels[probe.get(s, "Q")[0]] for s in range(begin, end, 8)]
        fn, header = members[0]
        assert all(member[0] == fn for member in members)
        nodes[node] = (fn, header)
        children, children_end = probe.get(node + 8, "2Q")
        return dict(header=header, members=[i for _, i in members], counts=probe.get(node + 0x98, "3Q"),
                    children=[read_loop(probe.get(s, "Q")[0], node) for s in range(children, children_end, 8)])

    def trace(vm, site, size, data):
        if site == loops.DISCOVER:
            discovered.append(by_owner[vm.reg_read(x86.UC_X86_REG_RCX)])
        elif site == ROOTS:
            owner = vm.reg_read(x86.UC_X86_REG_RSI) + 0x28
            info, = probe.get(owner + 0xA8, "Q")
            assert info == vm.reg_read(x86.UC_X86_REG_RDI)
            begin, end = probe.get(info + 0x18, "2Q")
            forest = [read_loop(probe.get(p, "Q")[0]) for p in range(begin, end, 8)]
            forests.append((by_owner[owner], forest))
        elif site in (CALL_ROOT, worker.ENTRY):
            fn, header = nodes[vm.reg_read(x86.UC_X86_REG_RDX)]
            (dispatched if site == CALL_ROOT else visited).append((fn, header))
        elif site == worker.PROFILE:
            loop = vm.reg_read(x86.UC_X86_REG_R12)
            profiles.append((*nodes[loop], probe.get(loop + 0x98, "Q")[0]))
        elif site == worker.SCAN:
            scans.append(labels[vm.reg_read(x86.UC_X86_REG_RDI)])
        else:
            admitted.append(nodes[vm.reg_read(x86.UC_X86_REG_R12)])
            if process_regions is None:
                vm.emu_stop()

    sites = (loops.DISCOVER, ROOTS, CALL_ROOT, worker.ENTRY, worker.PROFILE, worker.SCAN, worker.ACCEPT)
    hooks = [vm.hook_add(UC_HOOK_CODE, trace, begin=s, end=s) for s in sites]
    worker_services = process_regions(probe) if process_regions is not None else nullcontext()
    try:
        with worker_services:
            for reg, value in ((x86.UC_X86_REG_RSP, probe.stack_pointer), (x86.UC_X86_REG_RCX, probe.reserve(0x20)),
                               (x86.UC_X86_REG_RDX, probe.reserve(0x20)), (x86.UC_X86_REG_R8, context)):
                vm.reg_write(reg, value)
            vm.ctl_flush_tb()
            vm.emu_start(PASS, DONE, count=1_000_000 if process_regions is None else 24_000_000)
            assert vm.reg_read(x86.UC_X86_REG_RIP) == (worker.ACCEPT if admitted and process_regions is None else DONE)
    finally:
        for hook in hooks:
            vm.hook_del(hook)
    assert discovered == sorted(functions)
    visited_functions = [fn for fn, _ in forests]
    expected_roots = [(fn, root["header"]) for fn, forest in forests for root in forest]
    if admitted and process_regions is None:
        assert visited_functions == discovered[:len(visited_functions)] and dispatched == expected_roots[:len(dispatched)]
    else:
        assert visited_functions == discovered and dispatched == expected_roots
    return dict(discovered=discovered, forests=forests, dispatched=dispatched, visited=visited,
                passed_profile=profiles, scanned=scans, reached_graph=admitted)


def ordered_callers(image, decoder, regs, cs, frame, condition, shape, control):
    source, call_at = source_module(frame, condition, shape)
    probe = ProfiledConversionProbe(image)
    probe.profile(decoder, regs, cs, 1, 0, "missing", 200_000, False, caller_entries=100_000, registered=(),
                  taken_profile=(200_000, 20_001), source_module=(source, call_at))
    probe.inline(False)
    assert probe.clone_count == 1 and probe.regions(probe.functions[CALLER], 10, 2)["regions"] == 1
    converted = probe.run_conversion(shape, condition, control, head_prefix=("SUB64ri8", "MOV64rr", "CMP64rr"))
    finish_driver(probe, converted)
    for owner in probe.functions.values():
        place_blocks(probe, owner)

    def cfg():
        return tuple((b, probe.read_block_code(b), probe.pointer_vector(b + 0x28)) for fn in probe.functions.values()
                     for b in probe.vector(fn + 0x410))

    before = cfg()
    result = run_dispatch(probe, image, BC, probe.functions)
    assert before == cfg() and result["forests"] == [(CALLEE, []), (CALLER, [])]
    assert all(not result[k] for k in ("visited", "scanned", "reached_graph"))
    return dict(source_frame=frame, condition=condition, shape=shape, control=control, converted=converted["installed"],
                ordered_blocks=len(before), **result)


def cyclic_control(image, entries, backedges, inner=None):
    probe = loops.LoopAnalysisProbe(image)
    probe.heap_cursor, probe.allocations, probe.dominator_builds = probe.heap_base, {}, 0
    context, head = probe.reserve(0x420), probe.reserve(2 * 0x500)
    functions = put_address_tree(probe, head, ((CALLER, 0),), stride=0x500)
    probe.function = functions[CALLER]
    probe.put(context + 0xB0, "2Q", head, 1)
    probe.put(context + 0x3E8, "Q", BUILDER)
    visits = entries + backedges
    if inner is None:
        links = ((1,), (1, 2), ())
        counts, weights = (entries, visits, entries), ((entries,), (backedges, entries), ())
    else:
        inner_entries, inner_backedges = inner
        inner_visits = inner_entries + inner_backedges
        links = ((1,), (2, 4), (3,), (2, 4), (1, 5), ())
        counts = (entries, visits, inner_visits, inner_visits, visits, entries)
        weights = ((entries,), (inner_entries, visits - inner_entries), (inner_visits,),
                   (inner_backedges, inner_entries), (backedges, entries), ())
    probe.blocks = tuple(probe.reserve(0xD0) for _ in links)
    probe.wire_cfg(links, range(len(links)))
    for i, block in enumerate(probe.blocks):
        row = probe.reserve(32)
        probe.put_instruction(row, probe.reserve(16), worker.CODE["NOOP"], 0, 0x100 + i, ())
        probe.put(block, "2Q", row, row + 32)
    graph = Graph(0, tuple(Block(i, successors=tuple(Edge(t, EdgeKind.JUMP, w, 0) for t, w in zip(targets, weights[i], strict=True)))
                           for i, targets in enumerate(links)))
    probe.seed_profiles(graph, dict(enumerate(counts)), entries, 1.0)
    result = run_dispatch(probe, image, context, functions)
    root, = result["forests"][0][1]
    assert root["header"] == 1 and root["counts"] == (backedges, entries, entries)
    expected_visit = [(CALLER, 1)]
    if inner is None:
        assert not root["children"]
        target = 1 if backedges >= 10_000 else None
    else:
        child, = root["children"]
        assert child["header"] == 2 and child["counts"] == (inner_backedges, inner_entries, inner_entries)
        expected_visit.append((CALLER, 2))
        target = None
        if inner_backedges >= 10_000:
            target = 2
        elif inner_visits == 0 and backedges >= 10_000:
            target = 1
    assert result["visited"] == expected_visit
    assert result["reached_graph"] == ([] if target is None else [(CALLER, target)])
    eligible_blocks = {None: [], 1: [1] if inner is None else [1, 4], 2: [2, 3]}[target]
    assert sorted(result["scanned"]) == [(CALLER, i) for i in eligible_blocks]
    return dict(function_entries=entries, loop_backedges=backedges, inner=inner, **result)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[5])
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, operand in ((0x36A8F4, hex(loops.DISCOVER)), (0x36A971, "rdi, qword ptr [rsi + 0xd0]"),
                          (ROOTS, "rbx, qword ptr [rdi + 0x18]"), (CALL_ROOT, hex(worker.ENTRY)),
                          (0x376F52, hex(worker.ENTRY)), (0x376F6F, "qword ptr [r12 + 0x98], rax")):
        assert code[site].op_str == operand, hex(site)
    decoder, regs = NativeX86Decoder(image), {n: i for i, n in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    cases = (("triangle", "default"), ("triangle", "dry_run"), ("diamond", "default"))
    ordered = [ordered_callers(image, decoder, regs, cs, f, c, sh, mode)
               for f, c, (sh, mode) in product((40, 120), (4, 5), cases)]
    controls = [cyclic_control(image, n, b) for n, b in product((1, 200_000), (0, 9_999, 10_000, 10_001))]
    controls.extend(cyclic_control(image, 40, b, child) for b, child in
                    ((9_999, (0, 0)), (10_000, (0, 0)), (10_000, (1, 0)), (10_000, (1, 10_000))))
    totals = Counter(profiled_modules=len(ordered), converted_callers=sum(r["converted"] for r in ordered),
                     loop_controls=len(controls), ordered_block_comparisons=sum(r["ordered_blocks"] for r in ordered))
    for r in ordered + controls:
        totals.update(functions_analyzed=len(r["discovered"]), root_dispatches=len(r["dispatched"]),
                      worker_visits=len(r["visited"]), instruction_scans=len(r["scanned"]), graph_entries=len(r["reached_graph"]))
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, components=["false-dep-admission.json", "loop-analysis.json",
                "profiled-stack-allocation.json"], comparison=dict(totals=dict(totals), ordered=ordered, controls=controls),
                fixtures=["converted and retained callers at the original post-reorder pass boundary",
                          "constructed single and nested natural loops with independent function and backedge counts",
                          "original function traversal, loop discovery and admission through the first dependency-graph entry or final diagnostic"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
