"""Trace finalized branch counts and inlined blocks into Intel's misprediction region selector."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.inline_traversal import inline_callee_charge, remaining_inline_block_profile
from ibot.reference.mispredict import DEFAULT_OPTIONS, MASK32, branch_is_eligible
from ibot.reference.profile_records import U64_MAX
from .audit_intel_direct_call_inlining import ConnectedInliner
from .audit_intel_direct_call_profiles import CALLEE, CALLER
from .audit_intel_icp_jump_validation import RETURN
from .audit_intel_inline_clone import RANGES as CLONE_RANGES
from .audit_intel_inlined_call_emission import check_cloned_profile
from .audit_intel_mispredict_admission import BRANCH_GATE, DISCARD_BRANCH, FUNCTION_FILTER, OPTIONS, RATE_SCALE, RANGES as GATE_RANGES
from .audit_intel_mispredict_region_entry import COOKIE_RVA, EMPTY_KEY, ENTRY
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, VTABLE, map_ranges


ENUMERATE, MAKE_TREE, REGION_CALL = 0x85C5B0, 0x29A350, 0x85C6DC
NO_JOIN, HAS_JOIN = 0x85CB1C, 0x85CB36
RANGES = {
    "block_loop_and_profile_thresholds": (ENUMERATE, 0x85C6E1),
    "advance_to_next_owned_block": (DISCARD_BRANCH, 0x85C97E),
    "construct_postdominator_tree": (MAKE_TREE, 0x29A414),
    "calculate_postdominators": (0x2B1180, 0x2B1422),
    "look_up_immediate_postdominator": (ENTRY, 0x85CB41),
    "reduce_remaining_callee_profile": CLONE_RANGES["subtract_callee_count"],
    "scale_block_and_successors": CLONE_RANGES["scale_block_profile"],
}
# Original graph, tree and hash-table workers reached by the native postdominator calculation.
TREE_WORKERS = (
    (0x2777C0, 0x2778DA), (0x27F020, 0x27F023), (0x2800A0, 0x280164),
    (0x291B30, 0x291C95), (0x291CA0, 0x291D84), (0x291E20, 0x291F83), (0x291F90, 0x292074),
    (0x2A9710, 0x2A97DA), (0x2AE750, 0x2AE79F), (0x2AFE70, 0x2AFEF2), (0x2AFF00, 0x2AFF6D),
    (0x2AFF70, 0x2B00D8),
    (0x2B00E0, 0x2B01C4), (0x2B0400, 0x2B08D8), (0x2B08E0, 0x2B0A81),
    (0x2B0A90, 0x2B0F4A), (0x2B1430, 0x2B17A8), (0x2B3FC0, 0x2B458B),
    (0x2B54F0, 0x2B568D), (0x2B6000, 0x2B60C4), (0x2B6590, 0x2B661A),
    (0x2B6620, 0x2B669C), (0x2B6B40, 0x2B6BEB),
)
PROFILE_OPTIONS = ("min_execution_count", "min_known_rate_percent", "min_mispredict_count")
# External callee entries, caller entries, observed taken edges, observed taken-edge mispredictions.
PROFILES = {
    "at_five_percent": (200_000, 200_000, 200_000, 10_000),
    "below_five_percent": (200_001, 200_001, 200_001, 10_000),
    "at_absolute_minimum": (100_000, 100_000, 100_000, 10_000),
    "below_absolute_minimum": (100_000, 100_000, 100_000, 9_999),
    "clone_falls_below_minimum": (200_000, 100_000, 200_000, 10_000),
    "clone_reaches_minimum": (100_000, 200_000, 100_000, 5_000),
    "only_residual_eligible": (200_000, 50_000, 200_000, 20_000),
    "both_eligible_after_rounding": (200_000, 100_000, 200_000, 20_001),
    "inference_changes_denominator": (300_000, 300_000, 100_000, 10_000),
    "unknown_misses": (100_000, 200_000, 100_000, U64_MAX),
    "wrapped_edge_sum": ((1 << 32) + 200_000,) * 3 + (10_000,),
}


def read_postdominators(probe, owner, labels):
    tree, = probe.get(owner + 0xB8, "Q")
    buckets, size, tombstones, capacity = probe.get(tree + 0x30, "Q3I")
    assert size == len(labels) + 1 and tombstones == 0
    nodes = dict(probe.get(buckets + 16*i, "2Q") for i in range(capacity))
    nodes.pop(EMPTY_KEY, None)
    assert set(nodes) == {0, *labels} and probe.get(nodes[0], "2Q") == (0, 0)
    parents = {}
    for block, label in labels.items():
        key, parent = probe.get(nodes[block], "2Q")
        assert key == block
        parent_key, = probe.get(parent, "Q")
        assert parent == nodes[parent_key]
        parents[label] = labels[parent_key] if parent_key else None
    return parents


class ProfiledBranchProbe(ConnectedInliner):
    def __init__(self, image):
        super().__init__(image)
        methods = ("mispredict_function_filter", "conditional_block_test", "last_non_pseudo_instruction",
                   "x86_is_pseudo", "x86_is_conditional_branch", "descriptor_is_conditional_branch")
        stores = [(OPTIONS[name].store, OPTIONS[name].store + 10) for name in PROFILE_OPTIONS]
        spans = (*RANGES.values(), *TREE_WORKERS, *(GATE_RANGES[key] for key in methods), *stores)
        map_ranges(self.machine, image, spans, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((RATE_SCALE, RATE_SCALE + 8), (COOKIE_RVA, COOKIE_RVA + 8)),
                   UC_PROT_READ, reuse_pages=True)
        for table, slot, entry in ((VTABLE, 0x20, 0x39A080), (VTABLE, 0x68, 0x39A110), (ANALYSIS_VTABLE, 0x20, 0x2DB630)):
            self.put(table + slot, "Q", entry)
        for name in PROFILE_OPTIONS:
            option = OPTIONS[name]
            if not any(a <= option.storage <= b for a, b, _ in self.machine.mem_regions()):
                self.machine.mem_map(option.storage & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
            self.machine.emu_start(option.store, option.store + 10, count=1)
            assert self.get(option.storage, "I") == (getattr(DEFAULT_OPTIONS, name),)
        for site in (MAKE_TREE, BRANCH_GATE, REGION_CALL, NO_JOIN, HAS_JOIN):
            self.machine.hook_add(UC_HOOK_CODE, self.observe_selection, begin=site, end=site)

    def observe_selection(self, vm, site, _size, _data):
        if site == MAKE_TREE:
            assert vm.reg_read(x86.UC_X86_REG_RCX) == self.selection_owner
            self.tree_builds += 1
        elif site == BRANCH_GATE:
            slot = vm.reg_read(x86.UC_X86_REG_RBX)
            self.visited_blocks.append(self.get(slot, "Q")[0])
        elif site == REGION_CALL:
            assert vm.reg_read(x86.UC_X86_REG_RDX) == self.visited_blocks[-1]
            self.loop_context = vm.context_save()
        else:
            head = vm.reg_read(x86.UC_X86_REG_RDI)
            join = vm.reg_read(x86.UC_X86_REG_RAX)
            assert head == self.visited_blocks[-1] and (site == HAS_JOIN) == bool(join)
            self.joins[head] = join
            vm.emu_stop()

    def select(self, owner):
        assert self.call(FUNCTION_FILTER, ((x86.UC_X86_REG_RDX, owner),)) & 0xFF
        assert self.get(owner + 0xB8, "Q") == (0,)
        owned = self.vector(owner + 0x3E0)
        manager = self.reserve(0x90)
        self.put(manager + 0x60, "Q", owner)
        self.selection_owner = owner
        self.joins, self.visited_blocks, self.tree_builds = {}, [], 0
        self.put(self.stack_pointer, "Q", RETURN)
        vm = self.machine
        vm.reg_write(x86.UC_X86_REG_RSP, self.stack_pointer)
        vm.reg_write(x86.UC_X86_REG_RCX, manager)
        start = ENUMERATE
        while True:
            vm.emu_start(start, RETURN, count=200_000)
            pc = vm.reg_read(x86.UC_X86_REG_RIP)
            if pc == RETURN:
                break
            assert pc in (NO_JOIN, HAS_JOIN)
            # Each admitted head has reached the original selector's join decision. Resume the
            # outer scan without constructing or converting the region.
            vm.context_restore(self.loop_context)
            start = DISCARD_BRANCH
        assert self.tree_builds == 1 and tuple(self.visited_blocks) == owned
        assert vm.reg_read(x86.UC_X86_REG_RSP) == self.stack_pointer + 8

        index = {pointer: i for i, pointer in enumerate(owned)}
        tree = read_postdominators(self, owner, index)
        parents = [tree[i] for i in range(len(owned))]
        index[0] = None

        graph = self.describe_graph(owned, (self.call_symbol,))
        branches = []
        for ordinal, (execution_count, rows, edges, _) in enumerate(graph):
            conditional = bool(rows and rows[-1].opcode == "JCC_1")
            block = owned[ordinal]
            if not conditional:
                assert block not in self.joins
                continue
            first, second = edges
            admitted = block in self.joins
            assert admitted == branch_is_eligible(len(edges), conditional, execution_count, first[1], second[1], first[2])
            if admitted:
                assert index[self.joins[block]] == parents[ordinal]
            branches.append(dict(head=ordinal, executions=execution_count, edge_counts=[first[1], second[1]],
                                 first_edge_misses=first[2], rate_denominator=(first[1] + second[1]) & MASK32,
                                 admitted=admitted, postdominator=parents[ordinal]))
        return dict(blocks=len(owned), parents=parents, branches=branches)


def remaining_profiles(probe, before, requested):
    owner = probe.functions[CALLEE]
    original_entry = before["function_count"]
    assert probe.get(owner + 0x1A8, "Q") == (inline_callee_charge(original_entry, requested)[1],)
    graph = probe.describe_graph(probe.vector(owner + 0x3E0), (probe.call_symbol,))
    for i, (block, (executions, _, edges, _)) in enumerate(zip(before["blocks"], graph, strict=True)):
        source = tuple((count, miss) for _, count, miss in block["successors"])
        expected = remaining_inline_block_profile(original_entry, requested, before["block_counts"][i], source)
        assert (executions, tuple((count, miss) for _, count, miss in edges)) == expected


def check_large_counters(probe):
    # Isolate binary64 rounding from the source-text decoder and raw-profile format.
    function, block, blocks, edge = (probe.reserve(n) for n in (0x400, 0xA0, 8, 16))
    probe.put(function + 0x3E0, "QI", blocks, 1)
    probe.put(blocks, "Q", block)
    probe.put(block + 0x38, "QI", edge, 1)
    checked = []
    for entry, requested, count, hits, misses in (
        (10, 4, 8, 7, 11), (5, 2, U64_MAX, 7, U64_MAX), (0, 3, 8, 7, 11),
        (U64_MAX, 3, U64_MAX, 7, 11), (5, 0, U64_MAX, 7, 11),
        (1 << 53, (1 << 53) - 1, 1 << 53, 11, U64_MAX),
        ((1 << 53) + 1, 1 << 53, (1 << 53) + 1, 11, U64_MAX),
        (U64_MAX - 1, 1, U64_MAX - 1, (1 << 63) + 1, U64_MAX),
        (1 << 63, 1 << 62, 1 << 63, 1 << 63, 1 << 63),
    ):
        probe.put(function + 0x1A8, "Q", entry)
        probe.put(block + 0x98, "Q", count)
        probe.put(edge, "2Q", hits, misses)
        probe.call(CLONE_RANGES["subtract_callee_count"][0], ((x86.UC_X86_REG_RCX, function),
                   (x86.UC_X86_REG_RDX, requested)), count=1_000)
        actual = probe.get(block + 0x98, "Q")[0], (probe.get(edge, "2Q"),)
        assert actual == remaining_inline_block_profile(entry, requested, count, ((hits, misses),))
        after, = probe.get(function + 0x1A8, "Q")
        assert after == inline_callee_charge(entry, requested)[1]
        checked.append(dict(entry=entry, requested=requested, before=[count, hits, misses], entry_after=after,
                            block_after=actual[0], edge_after=actual[1][0]))
    return checked


def compare(image):
    probe, decoder = ProfiledBranchProbe(image), NativeX86Decoder(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for (name, (external, caller, hits, misses)), infer, registered in product(PROFILES.items(), (False, True), ((), (6,))):
        _, _, states, site_count = probe.profile(decoder, registers, cs, 1, 0, "missing", external, infer,
                                                caller_entries=caller, registered=registered, taken_profile=(hits, misses))
        assert site_count is None
        probe.inline(False)
        cloned = bool(probe.clone_count)
        assert cloned == (not registered)
        remaining_profiles(probe, states[CALLEE], caller if cloned else 0)
        if cloned:
            check_cloned_profile(probe, states)
        original = probe.select(probe.functions[CALLEE])
        after = probe.select(probe.functions[CALLER])
        assert original["parents"] == [None] * 3
        assert after["parents"] == ([1, None, 1, 1] if cloned else [None])
        source_branch, = original["branches"]
        assert len(after["branches"]) == int(cloned)
        source_selected = source_branch["admitted"]
        total_admitted = int(source_selected)
        if cloned:
            copied, = after["branches"]
            clone_selected = copied["admitted"]
            total_admitted += clone_selected
            totals.update(real_joins=clone_selected, clone_only=int(clone_selected and not source_selected),
                          source_only=int(source_selected and not clone_selected), both=int(source_selected and clone_selected))
            if name == "both_eligible_after_rounding":
                assert source_selected and clone_selected and source_branch["first_edge_misses"] == copied["first_edge_misses"] == 10_000
            if name == "clone_falls_below_minimum":
                assert not source_selected and not clone_selected and source_branch["first_edge_misses"] == copied["first_edge_misses"] == 5_000
        totals.update(modules=1, original_postdominator_trees=2, blocks_scanned=original["blocks"] + after["blocks"],
                      conditional_branches=1 + cloned, region_lookups=total_admitted,
                      virtual_joins=source_selected, inlined_calls=cloned)
        record = dict(profile=name, source_entries=external, caller_entries=caller, taken=hits, misses=misses,
                      infer_fall_throughs=infer, registered=registered, source=original, caller=after)
        digest.update(json.dumps(record, sort_keys=True).encode("ascii"))
        if cloned and (not infer or name == "inference_changes_denominator"):
            witnesses.append(record)
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses,
                residual_arithmetic=check_large_counters(probe))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    code, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    for site, operands in ((0x85C5C3, hex(MAKE_TREE)), (0x29A40F, "0x2b1180"), (0x85C68A, "eax, dword ptr [r8]"),
                           (REGION_CALL, hex(ENTRY)), (0x85CB0C, "rax, qword ptr [rax + 8]"), (0x85CB1A, hex(HAS_JOIN))):
        assert code[site].op_str == operands
    result = dict(sha256=digest, ranges=ranges, components=["direct-call-inlining.json", "inline-clone.json", "mispredict-admission.json"],
                  fixtures=["constructed two-function module and BTF0 profile, finalized and inlined by original routines",
                            "native postdominator construction on owned blocks, empty region cache, supplied allocator",
                            "original region selection observed through its real or virtual join decision"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
