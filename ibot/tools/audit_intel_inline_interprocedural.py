"""Run Intel's function scheduler with real candidate refresh and cascade cloning."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.inline_traversal import inline_callee_charge
from .audit_intel_icp_index_vector import IMMEDIATE
from .audit_intel_inline_pipeline import ADD, MOV, NOOP, RET, WIDTHS, InlinePipelineProbe
from .audit_intel_inline_schedule import NativeInlineScheduling
from .audit_intel_inline_tail_clone import install_native_tail_clone
from .audit_intel_inline_traversal import ALLOW_TAIL, CALL_PROFILE_NAME, COUNT_NAME, WORKER
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_x86_shortening import BUILDER, MASK64


CALL_GRAPH = ((1,), (2,), ())
FUNCTION_ORDER = (0, 1, 2)
ENTRY_COUNTS = (100, 40, 11)
NAMES = (COUNT_NAME, CALL_PROFILE_NAME)
TAIL_MARKER = (IMMEDIATE, (4 << 56) | 1)
ENCODED_SIZES = {**WIDTHS, "JMP_4": 5}


def write_call_chain(probe, symbols, tail, counts, leaf):
    first = probe.make_call(22, symbols)
    if tail:
        first = first._replace(opcode="JMP_4", operands=(*first.operands, TAIL_MARKER))
    second = probe.make_call(4, symbols)
    source = ((MOV, first) if tail else (MOV, first, RET), (ADD, second, RET), leaf)
    blocks = tuple(probe.reserve(0xD0) for _ in source)
    probe.block_ids = {block: index for index, block in enumerate(blocks)}
    for function, block, code, count, entry in zip(probe.functions, blocks, source, counts, ENTRY_COUNTS, strict=True):
        probe.put(function + 0xA0, "Q", probe.context)
        probe.put(function + 0xF8, "B", 1)
        probe.put(function + 0x1A8, "Qf", entry, 1.0)
        owned = probe.reserve(8)
        probe.put(owned, "Q", block)
        probe.put(function + 0x3E0, "Q2I", owned, 1, 1)
        probe.put(function + 0x410, "Q2I", owned, 1, 1)
        probe.put(block + 0x68, "Q", function)
        probe.put(block + 0x98, "Q", count)
        probe.write_block_code(block, code, 0)
    return source, blocks


class InlineInterproceduralProbe(NativeInlineScheduling, InlinePipelineProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_inline_schedule(image)
        install_native_tail_clone(self, image)
        self.machine.hook_add(UC_HOOK_CODE, self.note_worker, begin=WORKER, end=WORKER)

    def note_worker(self, uc, address, size, data):
        self.function_order.append(self.functions.index(uc.reg_read(UC_X86_REG_RDX)))

    def execute_chain(self, tail, counts, leaf, top_down, cascade, allow_tail):
        pass_state, result, symbols = self.prepare_pipeline(NAMES, cascade)
        self.put(ALLOW_TAIL, "B", int(allow_tail))
        self.put(BUILDER + 0x88, "QI", 0, 0)
        source, blocks = write_call_chain(self, symbols, tail, counts, leaf)
        summaries = tuple(self.summarize_existing(function, result) for function in self.functions)
        nodes = self.write_candidates(pass_state, summaries, 7)
        self.prepare_seen_callees(pass_state)
        self.write_call_graph(pass_state + 0x40, self.functions, FUNCTION_ORDER, CALL_GRAPH)
        self.function_order = []
        self.visit_in_schedule(pass_state, top_down)
        assert not self.locked
        code = tuple(self.read_block_code(block) for block in blocks)
        refreshed = tuple(self.get(nodes[function] + 0x1C, "IB") for function in self.functions)
        remaining = tuple(self.get(function + 0x1A8, "Q")[0] for function in self.functions)
        block_counts = tuple(self.get(block + 0x98, "Q")[0] for block in blocks)
        stats = tuple(self.get(pass_state + offset, "Q")[0] for offset in (0x100, 0x108, 0x110, 0x118, 0x120))
        return source, (code, summaries, refreshed, remaining, block_counts, self.function_order, self.clones, stats)


def summarize(rows):
    size = sum(ENCODED_SIZES[row.opcode] for row in rows)
    if rows and rows[-1].opcode == "RET64":
        size -= 1
    return size, any(row.opcode == "CALL64pcrel32" for row in rows)


def compare_schedule(source, counts, top_down, cascade, allow_tail):
    programs = [list(rows) for rows in source]
    entries, counts = list(ENTRY_COUNTS), list(counts)
    summaries = tuple(summarize(rows) for rows in programs)
    refreshed = list(summaries)
    order = list(reversed(FUNCTION_ORDER)) if top_down else list(FUNCTION_ORDER)
    clones = []
    requested = annotated = growth = edited_functions = 0
    for function in order:
        rows = programs[function]
        changed = False
        while True:
            edited_this_scan = False
            cursor = 0
            while cursor < len(rows):
                row = rows[cursor]
                tail = row.opcode == "JMP_4"
                if row.opcode not in ("CALL64pcrel32", "JMP_4") or counts[function] in (0, UNKNOWN_COUNT):
                    cursor += 1
                    continue
                callee = 1 if row.location == 22 else 2
                size, tail_only = refreshed[callee]
                if tail_only and not (tail and allow_tail):
                    cursor += 1
                    continue
                clones.append((function, row.location, callee))
                changed = edited_this_scan = True
                charge, left = inline_callee_charge(entries[callee], counts[function])
                requested += charge
                if row.location == 4 and len(row.operands) > 2:
                    annotated += 10
                growth += size - 5
                if entries[callee] and charge:
                    factor = left / entries[callee]
                    counts[callee] = 0 if counts[callee] == UNKNOWN_COUNT else int(counts[callee] * factor)
                entries[callee] = left
                copied = []
                for instruction in programs[callee]:
                    if instruction.opcode == "RET64" and not tail:
                        continue
                    if instruction.opcode == "CALL64pcrel32":
                        instruction = instruction._replace(operands=instruction.operands[:2])
                    copied.append(instruction)
                rows[cursor:cursor + 1] = copied
                cursor += len(copied)
            if not (cascade and edited_this_scan):
                break
        refreshed[function] = summarize(rows)
        edited_functions += int(changed)
    stats = (requested, annotated, len(clones), edited_functions, growth & MASK64)
    return tuple(tuple(rows) for rows in programs), summaries, tuple(refreshed), tuple(entries), tuple(counts), order, clones, stats


def compare(image):
    probe = InlineInterproceduralProbe(image)
    totals, witnesses = Counter(), []
    sample_counts = ((20, 40, 11), (40, 30, 4), (10, UNKNOWN_COUNT, 11), (0, 40, 11))
    for tail, counts, leaf, top_down, cascade, allow_tail in product(
        (False, True), sample_counts, ((RET,), (NOOP, MOV, RET)), (False, True), (False, True), (False, True),
    ):
        source, actual = probe.execute_chain(tail, counts, leaf, top_down, cascade, allow_tail)
        expected = compare_schedule(source, counts, top_down, cascade, allow_tail)
        assert actual == expected, (tail, counts, leaf, top_down, cascade, allow_tail, actual, expected)
        _, _, refreshed, remaining, _, order, clones, stats = actual
        totals.update(cases=1, function_visits=len(order), inline_calls=len(clones), changed_functions=stats[3],
                      nested_inline_calls=sum(caller == 0 and callee == 2 for caller, _, callee in clones))
        if counts == sample_counts[0] and leaf == (RET,) and allow_tail:
            witnesses.append(dict(tail_site=tail, top_down_option=top_down, cascade=cascade, order=order,
                                  calls=clones, remaining_counts=remaining, candidate_after=refreshed))
    return dict(comparisons=dict(totals), call_chain_witnesses=witnesses)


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
    result = dict(sha256=digest, audited_components=["inline-pipeline.json", "inline-schedule.json", "inline-tail-clone.json"],
                  synthetic_inputs=["decoded three-function chain and profile counts", "candidate table and call graph storage"],
                  **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
