"""Trace profiled calls to multiblock callees through the complete native inliner."""

import argparse
from collections import Counter
from dataclasses import replace
import hashlib
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import NamedTuple

from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.control_flow import EdgeKind, UNKNOWN_COUNT
from ibot.reference.decoded_module import normalize_decoded_function
from ibot.reference.inline_cfg import clone_multiblock_call
from ibot.reference.inline_module import _remaining_callee
from ibot.reference.x86_shortening import Instruction
from .audit_intel_dispatched_call_promotion import compare_setting, prepare_dispatcher
from .audit_intel_early_cfg import NORMALIZE
from .audit_intel_guarded_block_layout import LayoutDispatcher
from .audit_intel_guarded_caller_image import ArithmeticCaller, RAX, encodings, lea, memory
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_multiblock import ADD_EDGE, LABEL_NAME, MAKE_LABEL, NativeInlineBlocks
from .audit_intel_inline_traversal import POP
from .audit_intel_module_callsite_selection import GPRS
from .audit_intel_selected_call_rewrites import ADDRESS_TAG, TARGETS
from .audit_intel_vectorizer_lowering_branches import REPAIR


class MultiblockModule(ArithmeticCaller):
    swapped = False
    counts = (1500, 1100, 400)
    shape = "returns"
    nested = False
    prefix_call = False
    caller_quality = 1.0
    callee_quality = 1.0

    def __init__(self, image):
        super().__init__(image)
        self.vm.mem_write(self.base + MAKE_LABEL, b"\xc3")
        for entry, action in ((MAKE_LABEL, self.temp_label), (0x367546, self.resumed),
                              (0x36773f, self.charged), (POP, self.note_pop)):
            self.vm.hook_add(UC_HOOK_CODE, action, begin=self.base + entry, end=self.base + entry)

    def temp_label(self, vm, address, size, data):
        assert vm.reg_read(GPRS[0]) == self.mc
        name = vm.reg_read(GPRS[1])
        assert self.get(name, "Q") == (self.base + LABEL_NAME,) and self.get(name + 0x20, "H") == (0x103,)
        vm.reg_write(reg.UC_X86_REG_RAX, self.reserve(0x40))

    def clone(self, vm, address, size, data):
        super().clone(vm, address, size, data)
        self.registry, = self.get(vm.reg_read(reg.UC_X86_REG_RSP) + 0x30, "Q")
        self.creation_start = len(self.created)
        owner, label, _, target = self.clones[-1]
        self.before_clone = None
        if len(self.vector(target + 0x3e0)) > 1:
            graph = self.snapshot()
            source = next(b for b in graph[owner].blocks if b.label == label)
            start, = self.get(vm.reg_read(GPRS[2]), "Q")
            index = (vm.reg_read(GPRS[3]) - start) // 32
            self.before_clone = graph[owner], source, index, graph[target]

    def resumed(self, vm, address, size, data):
        returned, cursor = self.get(vm.reg_read(reg.UC_X86_REG_RAX), "2Q")
        start, = self.get(returned, "Q")
        owner, label = self.get(returned + 0x68, "2Q")
        count, = self.get(returned + 0x98, "Q")
        registered = tuple(self.get(b + 0x70, "Q")[0] for b in self.vector(self.registry + 0x18))
        self.resumptions.append((owner, label, (cursor - start) // 32, count,
                                 tuple(self.created[self.creation_start:]), registered))
        if self.before_clone is not None:
            self.multiblock_clones.append((self.before_clone, self.snapshot()[owner], self.resumptions[-1]))

    def charged(self, vm, address, size, data):
        if self.before_clone is not None:
            self.originals_after_charge.append(self.snapshot()[self.clones[-1][3]])

    def snapshot(self):
        return {owner: replace(fn, profile_quality=self.get(owner + 0x1b0, "f")[0])
                for owner, fn in super().snapshot().items()}

    def note_pop(self, vm, address, size, data):
        block, = self.get(vm.reg_read(GPRS[0]), "Q")
        self.pops.append(self.get(block + 0x68, "2Q"))

    def verify_schedule(self, inline, labels):
        assert [s.charged_count for s in inline.clones] == [0 if r[3] == UNKNOWN_COUNT else r[3] for r in self.resumptions]
        assert inline.heap_pops == tuple((owner, labels.get(block, block)) for owner, block in self.pops)

    def expression(self, symbol):
        expr = self.reserve(0x20)
        self.put(expr, "B7xQQ", 2, 0, symbol)
        return expr

    def write_block(self, block, code):
        start = self.reserve(32 * len(code))
        self.put(block, "3Q", start, start + 32 * len(code), start + 32 * len(code))
        for n, row in enumerate(code):
            self.write_row(start + 32 * n, row)

    def fixture(self, pattern, permuted):
        super().fixture(pattern, permuted)
        self.resumptions, self.pops, self.multiblock_clones, self.originals_after_charge = [], [], [], []
        for caller in self.owners[:2]:
            self.put(caller + 0x1b0, "f", self.caller_quality)
        owner = self.owners[2]
        old, = self.vector(owner + 0x3e0)
        extra = {"returns": 0, "backedge": 0, "join": 1, "detached": 1, "island": 2}[self.shape]
        labels = (self.get(old + 0x70, "Q")[0], *(self.reserve(0x40) for _ in range(2 + extra)))
        blocks = NativeInlineBlocks.setup_function(self, owner, labels, self.counts[0], self.callee_quality)
        entry, low, high = blocks[:3]
        for i, (block, count) in enumerate(zip(blocks, (*self.counts, *(19 for _ in range(extra))), strict=True)):
            self.put(block + 0x90, "2I", 1, 0)
            self.put(block + 0x98, "Q", count)
            self.put(block + 0xc1, "B", 1)
            self.put(block + 0x80, "I", 0x5000 + i * 0x10)
        if self.swapped:
            storage, = self.get(owner + 0x3e0, "Q")
            self.put(storage, "3Q", entry, high, low)
            self.put(high + 0xa0, "I", 1)
            self.put(low + 0xa0, "I", 2)
        self.write_block(entry, (Instruction("BT64ri8", 0, 0x5800, ((REGISTER, RAX), (IMMEDIATE, 0))),
                                 Instruction("JCC_1", 0, 0x5805, ((SYMBOL, self.expression(labels[2])), (IMMEDIATE, 2)))))

        def jump(target, loc):
            return Instruction("JMP_1", 0, loc, ((SYMBOL, self.expression(labels[target])),))

        for b, marker, loc in ((low, 1, 0x5840), (high, 5, 0x5860)):
            rows = [lea(marker, loc)]
            if self.nested and b == high:
                rows.append(Instruction("CALL64pcrel32", 0, 0x5870, ((SYMBOL, self.expression(TARGETS[1])),)))
            if self.shape == "backedge" and b == high:
                rows.append(jump(0, loc + 9))
                self.call(ADD_EDGE, b, entry, self.counts[2], 3)
            elif self.shape == "join":
                if b == low:
                    rows.append(jump(3, loc + 9))
                self.call(ADD_EDGE, b, blocks[3], self.counts[1 if b == low else 2], 1)
            else:
                rows.append(Instruction("RET64", 0, loc + 9, ()))
            self.write_block(b, rows)
        if extra == 1:
            self.write_block(blocks[3], (Instruction("RET64", 0, 0x5880, ()),))
        if extra == 2:
            for n, target in ((3, 4), (4, 3)):
                self.write_block(blocks[n], (lea(6, 0x5890 + n), jump(target, 0x58a0 + n)))
                self.call(ADD_EDGE, blocks[n], blocks[target], 19, 1)
        self.call(ADD_EDGE, entry, high, self.counts[2], 13)
        self.call(ADD_EDGE, entry, low, self.counts[1], 7)
        if self.prefix_call:
            block = self.vector(self.owners[1] + 0x3e0)[0]
            start, end = self.get(block, "2Q")
            original = [self.read_row(p, False) for p in range(start, end, 32)]
            identity = Instruction("LEA64r", 0, 0x59a0, ((REGISTER, RAX), *memory(RAX, 0)))
            call = Instruction("CALL64pcrel32", 0, 0x59a9, ((SYMBOL, self.expression(TARGETS[0])),))
            self.write_block(block, (identity, call, *original))
        self.source = self.snapshot()


class Case(NamedTuple):
    shape: str = "returns"
    swapped: bool = False
    joined: bool = False
    top_down: bool = False
    cascade: bool = True
    nested: bool = False
    prefix_call: bool = False
    counts: tuple[int, int, int] = (1500, 1100, 400)
    caller_quality: float = 1.0
    callee_quality: float = 1.0
    percentage: int = 99
    disabled: str = ""


def configurations():
    for shape, swapped, joined, top in product(("returns", "join", "backedge", "detached", "island"),
                                               (False, True), (False, True), (False, True)):
        yield Case(shape, swapped, joined, top, cascade=not (swapped and joined), prefix_call=True)
    for shape, top, cascade, joined in product(("returns", "join", "backedge"), (False, True), (False, True), (False, True)):
        yield Case(shape, True, joined, top, cascade, nested=True, prefix_call=True)
    for profile, host_q, target_q in product(((20, 15, 5), (0, 13, 0), (UNKNOWN_COUNT, 24, UNKNOWN_COUNT),
                                             (1 << 55 | 31, 1 << 54 | 7, 1 << 54 | 23)),
                                            (0.75, 1.0), (0.5, 1.0)):
        yield Case("returns", True, True, counts=profile, caller_quality=host_q, callee_quality=target_q)
    for pct, disabled in product((0, 60, 99, 100), ("DoICP", "DoInline", "DoReorder")):
        yield Case("join", True, True, prefix_call=True, percentage=pct, disabled=disabled)


def verify_clones(vm, describe, case):
    totals, examples = Counter(), {}
    for (before, after, outcome), debited in zip(vm.multiblock_clones, vm.originals_after_charge, strict=True):
        caller, block, cursor, callee = before
        owner, resume, index, charge, born, registered = outcome
        labels = iter(born)
        clone = clone_multiblock_call(block, cursor, callee, caller.profile_quality, describe, frozenset((4, ADDRESS_TAG)),
                                      lambda: next(labels))
        assert next(labels, None) is None
        assert (clone.resume, clone.cursor, clone.registered) == (resume, index, registered)
        assert tuple(b.label for b in clone.updates[1:]) == born
        blocks = {b.label: b for b in caller.blocks}
        blocks.update((b.label, b) for b in clone.updates)
        assert after == replace(caller, blocks=tuple(blocks.values()), layout=(*caller.layout, *born))
        _, remaining = _remaining_callee(callee, charge)
        assert debited == remaining
        split = bool(block.code[cursor + 1:])
        prefix_split = clone.registered[0] != block.label
        reuse = not split and resume not in born and resume != block.label
        input_slots = {b.label: i for i, b in enumerate(callee.blocks)}
        copied_arms = tuple(b for b in clone.updates[1:] if b.label != resume and b.label != clone.registered[0])
        totals.update(checked_clones=1, cloned_blocks=len(born), copied_arms=len(copied_arms),
                      registered_blocks=len(registered), new_continuations=int(split), reused_continuations=int(reuse),
                      separated_entry_prefixes=int(prefix_split), different_resume_charges=int(block.count != charge),
                      cloned_calls_with_partial_profile=int(caller.profile_quality != 1.0 or callee.profile_quality != 1.0),
                      skipped_detached_blocks=int(case.shape == "detached" and len(copied_arms) + 1 < len(callee.blocks)),
                      disconnected_cycle_blocks=2 * int(case.shape == "island"))
        categories = []
        if reuse and block.count != charge and callee.count not in (0, UNKNOWN_COUNT):
            categories.append("reused continuation with different profile count")
        if split and prefix_split:
            categories.append("entry backedge with caller prefix and suffix")
        if case.swapped and case.shape == "returns" and callee.count and caller.profile_quality == callee.profile_quality == 1.0:
            categories.append("callee owned order differs from physical order")
        if case.shape == "island":
            categories.append("disconnected component with internal edges")
        if case.nested and copied_arms:
            categories.append("outer clone after the nested call became eligible")
        for category in categories:
            if category in examples:
                continue
            examples[category] = dict(case=case._asdict(), caller=vm.owners.index(owner), site=block.code[cursor].location,
                                      call_block_count=block.count, resumed_count=charge, callee_before=callee.count,
                                      callee_after=debited.count, entry_prefix_split=prefix_split, suffix_split=split,
                                      source_owned_first_locations=[b.code[0].location if b.code else None for b in callee.blocks],
                                      source_layout=[input_slots[label] for label in callee.layout],
                                      cloned_arms=[dict(count=b.count, instructions=[r.opcode for r in b.code],
                                                        locations=[r.location for r in b.code]) for b in copied_arms])
    return totals, examples


def run_case(dispatch, describe, case):
    vm = dispatch.module
    for name in ("shape", "swapped", "nested", "prefix_call", "counts", "caller_quality", "callee_quality"):
        setattr(vm, name, getattr(case, name))
    settings = {case.disabled: 0} if case.disabled else {}
    stats, witness, final = compare_setting(dispatch, "balanced", case.percentage, False, settings, True, case.joined,
                                           False, case.top_down, with_block_layout=True, describe=describe, cascade=case.cascade,
                                           verify_schedule=vm.verify_schedule)
    clone_stats, examples = verify_clones(vm, describe, case)
    stats.update(clone_stats)
    return stats, witness, final, examples


def normalization_controls(vm):
    """Distinguish removal, edge redirection and duplicate outcomes at the native repair call."""
    repairs, controls = [], {}
    def note_repair(machine, address, size, data):
        repairs.append(machine.reg_read(GPRS[0]))

    hook = vm.vm.hook_add(UC_HOOK_CODE, note_repair, begin=vm.base + REPAIR, end=vm.base + REPAIR)
    for name in ("detached", "forwarded", "duplicates after forwarding", "initial duplicates"):
        vm.fixture("balanced", False)
        owner = vm.owners[2]
        labels = tuple(vm.reserve(0x40) for _ in range(5))
        blocks = NativeInlineBlocks.setup_function(vm, owner, labels, 10, 1.0)
        entry, unused, low, extra, high = blocks
        for b in blocks:
            vm.put(b + 0x90, "2I", 1, 0)
            vm.put(b + 0x98, "Q", 10)
            vm.put(b + 0xc1, "B", 1)
        target = (SYMBOL, vm.expression(labels[-1]))
        vm.write_block(entry, (Instruction("BT64ri8", 0, 1, ((REGISTER, RAX), (IMMEDIATE, 0))),
                               Instruction("JCC_1", 0, 2, (target, (IMMEDIATE, 2)))))
        vm.write_block(extra, (Instruction("JMP_1", 0, 0x777, (target,)),))
        for b in (low, high):
            vm.write_block(b, (Instruction("RET64", 0, 13, ()),))
        vm.call(ADD_EDGE, extra, high, 6, 0)
        vm.call(ADD_EDGE, entry, high, 7, 2)
        other = {"detached": low, "forwarded": unused, "duplicates after forwarding": unused, "initial duplicates": high}
        vm.call(ADD_EDGE, entry, other[name], 3, 1)
        if name in ("forwarded", "duplicates after forwarding"):
            vm.call(ADD_EDGE, unused, low if name == "forwarded" else high, 3, 1)
        original = vm.snapshot()[owner]
        if name == "initial duplicates":
            # Both symbols are identical. The native CFG slots still designate
            # the taken and fallthrough outcomes respectively.
            first, *rest = original.blocks
            taken, fall = first.successors
            original = replace(original, blocks=(replace(first, successors=(taken, replace(fall, kind=EdgeKind.FALLTHROUGH))), *rest))
        repairs.clear()
        vm.call(NORMALIZE, vm.counters, owner)
        native = vm.snapshot()[owner]
        assert native == normalize_decoded_function(original), (name, native, normalize_decoded_function(original))
        assert repairs == ([] if name == "detached" else [owner])
        removed, duplicates = vm.get(vm.counters + 0x10, "2Q")
        assert removed == 1 and duplicates == int("duplicates" in name)
        code = {b.label: [r.opcode for r in b.code] for b in native.blocks}
        controls[name] = dict(blocks_removed=removed, duplicate_pairs=duplicates, native_repairs=len(repairs),
                              entry=code[labels[0]], unrelated_neighbor_jump=code[labels[3]])
    vm.vm.hook_del(hook)
    return controls


def audit(dll):
    sha, dispatch = prepare_dispatcher(dll, dispatcher_type=LayoutDispatcher, module_type=MultiblockModule)
    totals, examples, digest = Counter(), {}, hashlib.sha256()
    with TemporaryDirectory() as temp:
        _, describe = encodings(Path(temp))
        for case in configurations():
            try:
                counts, witness, final, cases = run_case(dispatch, describe, case)
            except Exception as exc:
                exc.add_note(f"multiblock inlining configuration {case}")
                raise
            totals.update(counts)
            for key, value in cases.items():
                examples.setdefault(key, value)
            digest.update(repr((case, counts, witness, final, dispatch.module.resumptions)).encode("ascii"))
    assert all(totals[key] for key in ("checked_clones", "separated_entry_prefixes", "different_resume_charges",
                                       "cloned_calls_with_partial_profile", "skipped_detached_blocks", "disconnected_cycle_blocks"))
    return dict(sha256=sha, comparison=totals, results_sha256=digest.hexdigest(), examples=examples,
                normalization_controls=normalization_controls(dispatch.module),
                native_worker_rvas={"inliner": "0x3657c0", "clone": "0x3662d0", "profile_debit": "0x2a14a0"},
                scope=["complete native promotion and inliner on the same decoded five-function modules",
                       "ordinary calls with separate returning arms, a shared return, entry backedges and detached components",
                       "native heap pops, cloned instructions and annotations, successor profile words, cursor and cascade order",
                       "full and partial profiles, both schedules, a nested direct call and block placement plus late normalization"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
