"""Run the Intel inliner, its encoder, annotation reader, and clone together."""

import argparse
from collections import Counter
import hashlib
from itertools import permutations, product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R14, UC_X86_REG_RAX,
    UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.inline_heap import InlineBlockHeap
from ibot.reference.inline_traversal import inline_callee_charge
from .audit_intel_icp_call_candidates import HASH_NAME, HASH_SECRET, RANGES as ANNOTATION_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_inline_candidates import NON_LEAF, install_native_candidate_worker
from .audit_intel_inline_clone_worker import NativeInlineClone, Row
from .audit_intel_inline_traversal import (
    ALLOCATION_FREE, ALLOW_TAIL, ANNOTATION, CALL_PROFILE_NAME, CALL_SIZE, CASCADE,
    CLONE, COUNT_NAME, IGNORE_TRAMPOLINES, SUMMARY, WORKER, InlineTraversalProbe,
)
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_x86_emission import EMIT_CONTEXT, ENCODER, EXPRESSION_ARENA
from .audit_intel_x86_shortening import BUILDER, MASK64, SUBTARGET, map_ranges


RANGES = {
    "lookup_current_inline_candidate": (0x3691E0, 0x3692C6),
    **{name: ANNOTATION_RANGES[name] for name in (
        "get_profile_annotation", "annotation_name_hash", "hash_string_bytes",
        "lookup_string_by_hash", "check_annotation_tag", "compare_string_bytes",
    )},
    "refresh_candidate_after_traversal": (0x3677B6, 0x3677F3),
}
DATA = ((HASH_SECRET, HASH_SECRET + 0xC0), (COUNT_NAME, COUNT_NAME + 6), (CALL_PROFILE_NAME, CALL_PROFILE_NAME + 12))
NAMES = ((COUNT_NAME, "Count", 0x50), (CALL_PROFILE_NAME, "CallProfile", 0x72))
TAGS = {address: tag for address, _, tag in NAMES}
METADATA = {22: (0, (9, 11)), 4: (None, (3, 7)), 15: (13, ())}
TARGETS = {22: 1, 4: 2, 15: 1}
WIDTHS = {"RET64": 1, "NOOP": 1, "CALL64pcrel32": 5, "MOV64rr": 3, "ADD64rr": 3}
NOOP, RET = Row("NOOP", 50), Row("RET64", 55)
MOV = Row("MOV64rr", 51, ((REGISTER, 0x33), (REGISTER, 0x36)))
ADD = Row("ADD64rr", 52, ((REGISTER, 0x33), (REGISTER, 0x33), (REGISTER, 0x38)))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x3677BE, "call", "0x368190"), (0x3677D9, "call", "0x3691e0"),
        (0x3677EB, "movsd", "qword ptr [rdx + 0x18], xmm0"),
        (0x35F35D, "call", "0x32ed20"), (0x35F376, "call", "0x32eae0"),
        (0x35F3BA, "call", "0x310a10"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, audited_components=["inline-traversal.json", "inline-candidates.json", "inline-clone-worker.json"],
                annotation_data={hex(a): hashlib.sha256(read_rva(image, a, b - a)).hexdigest() for a, b in DATA},
                fixtures=["decoded functions and populated symbol and annotation tables", "x86 encoder context and temporary label",
                          "runtime allocation, copy and shared-lock services"])


class InlinePipelineProbe(NativeInlineClone, InlineTraversalProbe):
    def __init__(self, image):
        super().__init__(image)
        for address in (CLONE, CALL_SIZE, ANNOTATION, ALLOCATION_FREE):
            self.machine.hook_del(self.service_hooks.pop(address))
        self.install_native_clone(image)
        install_native_candidate_worker(self, image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.note_clone, begin=CLONE, end=CLONE)

    def lock(self, uc, address, size, data):
        mutex = uc.reg_read(UC_X86_REG_RCX)
        assert not self.locked and mutex in (self.context + 0x328, BUILDER + 0x198)
        self.locked = mutex

    def unlock(self, uc, address, size, data):
        assert self.locked == uc.reg_read(UC_X86_REG_RCX)
        self.locked = False

    def create_temp_label(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == EMIT_CONTEXT
        uc.reg_write(UC_X86_REG_RAX, self.temp_label)

    def visit(self, uc, address, size, data):
        block = self.block_ids[uc.reg_read(UC_X86_REG_RSI)]
        location, = self.get(uc.reg_read(UC_X86_REG_R14) + 8, "Q")
        self.visits.append((block, location))

    def note_clone(self, uc, address, size, data):
        block = self.block_ids[uc.reg_read(UC_X86_REG_R8)]
        site, = self.get(uc.reg_read(UC_X86_REG_R9) + 8, "Q")
        callee, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x28, "Q")
        self.clones.append((block, site, self.functions.index(callee)))

    def write_annotation_dictionary(self, enabled):
        capacity = 8
        table = self.reserve(12 * capacity + 8)
        key, occupancy = self.reserve(16), set()
        for address, name, tag in NAMES:
            if address not in enabled:
                continue
            entry = self.reserve(40)
            name = name.encode("ascii")
            self.put(entry, f"QI4x{len(name)}s", len(name), tag, name)
            self.put(key, "2Q", address, len(name))
            hash_value = self.call(HASH_NAME, ((UC_X86_REG_RCX, key),), count=10_000)
            slot, step = hash_value & (capacity - 1), 1
            while slot in occupancy:
                slot = (slot + step) & (capacity - 1)
                step += 1
            occupancy.add(slot)
            self.put(table + 8 * slot, "Q", entry)
            self.put(table + 8 * (capacity + 1) + 4 * slot, "I", hash_value)
        self.put(BUILDER + 0x70, "Q4I", table, capacity, len(occupancy), 0, 16)

    def make_call(self, location, symbols):
        target = self.reserve(0x20)
        self.put(target, "B7xQQ", 2, 0, symbols[TARGETS[location]])
        operands = [(SYMBOL, target), (MARKER, 0)]
        count, profile = METADATA[location]
        if count is not None:
            owner = self.reserve(16)
            self.put(owner + 8, "Q", count)
            operands.append((IMMEDIATE, (TAGS[COUNT_NAME] << 56) | owner))
        if profile:
            owner, rows = self.reserve(24), self.reserve(32 * len(profile))
            self.put(owner + 8, "Q2I", rows, len(profile), len(profile))
            for index, value in enumerate(profile):
                self.put(rows + 32 * index + 16, "Q", value)
            operands.append((IMMEDIATE, (TAGS[CALL_PROFILE_NAME] << 56) | owner))
        return Row("CALL64pcrel32", location, tuple(operands))

    def summarize_existing(self, function, summary):
        returned = self.call(SUMMARY, ((UC_X86_REG_RCX, summary), (UC_X86_REG_RDX, function)), count=140_000)
        eligible, size, tail_only = self.get(summary, "B3xIB")
        assert returned == summary and eligible == 1
        return size, bool(tail_only)

    def initialize_inliner(self, names, cascade):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.locked, self.pops, self.visits, self.clones = False, [], [], []
        self.context, pass_state, summary, self.temp_label = (self.reserve(n) for n in (0x480, 0x170, 16, 0x28))
        self.put(self.context + 0x3E8, "Q", BUILDER)
        self.put(self.context + 0x3B0, "Q", ENCODER)
        self.put(self.context + 0x3D0, "Q", SUBTARGET)
        self.put(self.context + 0x360, "Q", EMIT_CONTEXT)
        self.put(EMIT_CONTEXT + 0xB8, "Q", self.reserve(0x40))
        self.put(EMIT_CONTEXT + 0xE8, "2Q", EXPRESSION_ARENA, EXPRESSION_ARENA + 0x400)
        for flag, value in ((NON_LEAF, 0), (ALLOW_TAIL, 1), (IGNORE_TRAMPOLINES, 1), (CASCADE, int(cascade))):
            self.put(flag, "B", value)
        self.write_annotation_dictionary(names)
        return pass_state, summary

    def prepare_pipeline(self, names, cascade):
        pass_state, summary = self.initialize_inliner(names, cascade)
        self.functions = tuple(self.reserve(0x500) for _ in range(3))
        symbols = write_profile_call_symbols(self, self.context, self.functions, (0, 1, 2))
        return pass_state, summary, symbols

    def run_pipeline(self, layout, counts, bodies, names, cascade):
        pass_state, summary, symbols = self.prepare_pipeline(names, cascade)
        caller_program = (
            (NOOP, self.make_call(22, symbols), RET),
            (MOV, self.make_call(4, symbols), NOOP, self.make_call(15, symbols), RET),
            (NOOP,),
        )
        for function, rows, profiled_counts in zip(self.functions, (caller_program, (bodies[0],), (bodies[1],)),
                                                   (counts, (40,), (11,)), strict=True):
            blocks = tuple(self.reserve(0xD0) for _ in rows)
            owned = self.reserve(len(blocks) * 8)
            self.put(function + 0xA0, "Q", self.context)
            self.put(function + 0xF8, "B", 1)
            self.put(function + 0x1A8, "Qf", 100 if function == self.functions[0] else profiled_counts[0], 1.0)
            self.put(function + 0x3E0, "Q2I", owned, len(blocks), len(blocks))
            self.put(owned, f"{len(blocks)}Q", *blocks)
            for block, block_rows, count in zip(blocks, rows, profiled_counts, strict=True):
                self.put(block + 0x68, "Q", function)
                self.put(block + 0x98, "Q", count)
                self.write_block_code(block, block_rows, 0)
            if function == self.functions[0]:
                self.block_ids = {pointer: i for i, pointer in enumerate(blocks)}
                ordered = self.reserve(len(layout) * 8)
                self.put(ordered, f"{len(layout)}Q", *(blocks[i] for i in layout))
                self.put(function + 0x410, "Q2I", ordered, len(layout), len(layout))
        return caller_program, self.execute_inliner(pass_state, summary)

    def execute_inliner(self, pass_state, summary):
        summaries = tuple(self.summarize_existing(function, summary) for function in self.functions)
        candidates = self.write_candidates(pass_state, summaries, 7)
        caller = self.functions[0]
        self.prepare_seen_callees(pass_state)
        changed = self.call(WORKER, ((UC_X86_REG_RCX, pass_state), (UC_X86_REG_RDX, caller)), count=500_000)
        assert not self.locked
        rows = tuple(self.read_block_code(block) for block in self.block_ids)
        counts_after = tuple(self.get(function + 0x1A8, "Q")[0] for function in self.functions[1:])
        refreshed_size, refreshed_tail_only = self.get(candidates[caller] + 0x1C, "IB")
        stats = tuple(self.get(pass_state + off, "Q")[0] for off in (0x100, 0x108, 0x110, 0x120))
        seen_count, = self.get(pass_state + 0x138, "Q")
        assert seen_count == len({callee for _, _, callee in self.clones})
        return (changed, rows, self.pops, self.visits, self.clones, counts_after, summaries,
                (refreshed_size, bool(refreshed_tail_only)), stats)


def summary_for_fixture(blocks):
    size = sum(WIDTHS[row.opcode] for rows in blocks for row in rows)
    tail_only = any(row.opcode == "CALL64pcrel32" for rows in blocks for row in rows)
    if len(blocks) == 1 and blocks[0][-1].opcode == "RET64":
        size -= 1
    return size, tail_only


def expected_pipeline(layout, counts, body_rows, program, names, cascade):
    counts = dict(enumerate(counts))
    heap = InlineBlockHeap(layout, counts)
    summaries = tuple(summary_for_fixture(rows) for rows in (program, (body_rows[0],), (body_rows[1],)))
    rows = [list(block) for block in program]
    charge, annotations, growth = 0, 0, 0
    popped, visited, clones, entries = [], [], [], [40, 11]
    while heap:
        index, cursor = heap.pop(), 0
        popped.append(index)
        block = rows[index]
        while cursor < len(block):
            site = block[cursor].location
            visited.append((index, site))
            if block[cursor].opcode != "CALL64pcrel32" or counts[index] in (0, UNKNOWN_COUNT):
                cursor += 1
                continue
            target = TARGETS[site]
            clones.append((index, site, target))
            transferred, entries[target - 1] = inline_callee_charge(entries[target - 1], counts[index])
            charge += transferred
            count, profile = METADATA[site]
            if COUNT_NAME in names and count is not None:
                annotations += count
            elif CALL_PROFILE_NAME in names:
                annotations += sum(profile)
            growth += summaries[target][0] - 5
            copied = body_rows[target - 1][:-1]
            block[cursor:cursor + 1] = copied
            cursor += len(copied)
            if cascade:
                heap.push(index)
    output = tuple(tuple(block) for block in rows)
    stats = (charge, annotations, len(clones), growth & MASK64)
    return int(bool(clones)), output, popped, visited, clones, tuple(entries), summaries, summary_for_fixture(output), stats


def compare(image):
    probe = InlinePipelineProbe(image)
    totals, witnesses = Counter(), []
    for layout, counts, leaf_body, names, cascade in product(
        (*permutations(range(3)), (0, 1)), ((30, 30, 30), (31, 7, 0), (11, UNKNOWN_COUNT, 11), (0, UNKNOWN_COUNT, 30)),
        ((RET,), (MOV, RET)), ((), (COUNT_NAME,), (CALL_PROFILE_NAME,), (COUNT_NAME, CALL_PROFILE_NAME)), (False, True),
    ):
        bodies = (leaf_body, (ADD, MOV, NOOP, RET))
        original, actual = probe.run_pipeline(layout, counts, bodies, names, cascade)
        expected = expected_pipeline(layout, counts, bodies, original, names, cascade)
        assert actual == expected, (layout, counts, leaf_body, names, cascade, actual, expected)
        changed, _, popped, visited, cloned, entries, summaries, refreshed, stats = actual
        totals.update(cases=1, modified_callers=changed, popped_blocks=len(popped), instruction_visits=len(visited),
                      native_clones=len(cloned), annotated_count_sum=stats[1])
        if counts == (30, 30, 30) and leaf_body == (MOV, RET) and names == (COUNT_NAME, CALL_PROFILE_NAME):
            witnesses.append(dict(starting_layout=layout, cascade=cascade, clones=cloned, entry_counts_after=entries,
                                  caller_candidate_before=summaries[0], caller_candidate_after=refreshed, stats=stats))
    return dict(comparisons=dict(totals), pipeline_witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
