"""Replay the complete Intel inliner with a call inside the cloned multiblock body."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.inline_traversal import inline_callee_charge
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_interprocedural import ENCODED_SIZES, NAMES, TAIL_MARKER
from .audit_intel_inline_multiblock import NativeInlineBlocks
from .audit_intel_inline_pass import InlinePassProbe, PASS
from .audit_intel_inline_pipeline import ADD, MOV, NOOP, RET
from .audit_intel_inline_schedule import TOP_DOWN
from .audit_intel_inline_traversal import ALLOW_TAIL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_x86_emission import EMIT_CONTEXT
from .audit_intel_x86_shortening import BUILDER, MASK64


RANGES = {"enqueue_new_clone_blocks": (0x367561, 0x36761F), "return_created_block": (0x2C5F82, 0x2C5FB7)}
ADDRESSES = (0x400000, 0x401000, 0x402000)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert instructions[0x2C5FB6].mnemonic == "ret"
    for site, mnemonic, operands in (
        (0x3675C0, "mov", "rcx, qword ptr [rsi + 0x98]"), (0x367602, "add", "r15, 8"),
        (0x2C5F8D, "mov", "dword ptr [rbx + 0xa0], ecx"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, audited_components=["inline-pass.json", "inline-multiblock.json", "inline-early-cfg.json"],
                fixtures=["decoded caller, three-block callee with one nested call, and leaf callee", "assembler and allocation"])


class InlineMultiblockPassProbe(NativeInlineBlocks, InlinePassProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_native_blocks(image)
        self.machine.hook_add(UC_HOOK_CODE, self.note_new_block, begin=0x2C5FB6, end=0x2C5FB6)

    def note_new_block(self, uc, address, size, data):
        block = uc.reg_read(UC_X86_REG_RAX)
        owner, = self.get(block + 0x68, "Q")
        index, = self.get(block + 0xA0, "I")
        assert block not in self.block_ids
        self.block_ids[block] = (self.functions.index(owner), index)

    def run_multiblock(self, tail, counts, leaf, top_down, cascade, allow_tail):
        _, result = self.initialize_inliner(NAMES, cascade)
        self.mc_context = EMIT_CONTEXT
        expressions = self.reserve(0x1800)
        self.put(self.mc_context + 0xE8, "2Q", expressions, expressions + 0x1800)
        self.new_labels = []
        self.put(result, "Q", 1)
        self.register_function_tree(ADDRESSES)
        symbols = write_profile_call_symbols(self, self.context, self.functions, (0, 1, 2))
        self.put(TOP_DOWN, "B", int(top_down))
        self.put(ALLOW_TAIL, "B", int(allow_tail))
        self.put(BUILDER + 0x88, "QI", 0, 0)
        stream, buffer = self.reserve(0x80), self.reserve(0x800)
        self.put(self.context + 0x410, "Q", stream)
        self.put(stream + 0x10, "3Q", buffer, buffer + 0x800, buffer)
        a_weight, b_first, b_second, leaf_count = counts
        ends = (100, b_first + b_second, leaf_count)
        labels = tuple(tuple(self.reserve(0x28) for _ in range(n)) for n in (1, 3, 1))
        blocks = tuple(self.setup_function(function, names, count, 1.0)
                       for function, names, count in zip(self.functions, labels, ends, strict=True))
        for function in self.functions:
            self.put(function + 0xF8, "B", 1)
        self.block_ids = {block: (i, j) for i, group in enumerate(blocks) for j, block in enumerate(group)}
        (caller,), (head, call_arm, other_arm), (last,) = blocks
        for block, count in zip((caller, head, call_arm, other_arm, last), (a_weight, ends[1], b_first, b_second, leaf_count), strict=True):
            self.put(block + 0x98, "Q", count)
        outer = self.make_call(22, symbols)
        if tail:
            outer = outer._replace(opcode="JMP_4", operands=(*outer.operands, TAIL_MARKER))
        nested = self.make_call(4, symbols)
        expression = self.reserve(0x20)
        self.put(expression, "B7xQQ", 2, 0, labels[1][1])
        branch = Row("JCC_1", 17, ((SYMBOL, expression), (IMMEDIATE, 5)))
        program = (((MOV, outer) if tail else (MOV, outer, RET),),
                   ((ADD, branch), (NOOP, nested, RET), (MOV, RET)), (leaf,))
        for group, codes in zip(blocks, program, strict=True):
            for block, code in zip(group, codes, strict=True):
                self.write_block_code(block, code, 0)
        self.add_edge(head, call_arm, b_first, 5)
        self.add_edge(head, other_arm, b_second, 3)
        self.function_order, self.before, self.after, self.graph, self.stats = [], None, None, None, None
        returned = self.call(PASS, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, result), (UC_X86_REG_R8, self.context)), count=1_000_000)
        assert returned == result and self.get(result, "Q") == (0,) and not self.locked
        assert self.graph[0] == (0, 1, 2) and self.graph[2:4] == (((1,), (2,), ()), ((), (0,), (1,)))
        rewritten = []
        for function in self.functions:
            owned = self.pointer_vector(function + 0x3E0)
            assert owned == self.pointer_vector(function + 0x410)
            assert tuple(self.get(block + 0xA0, "2I") for block in owned) == tuple((i, i) for i in range(len(owned)))
            rewritten.append(self.describe_graph(owned, symbols))
        entries = tuple(self.get(function + 0x1A8, "Q")[0] for function in self.functions)
        end, = self.get(stream + 0x20, "Q")
        output = bytes(self.machine.mem_read(buffer, end - buffer)).decode("ascii")
        return tuple(rewritten), entries, self.clones, self.before, self.after, self.stats, output


def compare(image):
    probe = InlineMultiblockPassProbe(image)
    totals, witnesses = Counter(), []
    digest = hashlib.sha256()
    profiles = ((20, 28, 12, 14), (80, 8, 24, 5), (0, 28, 12, 14), (UNKNOWN_COUNT, 12, 28, 30), (2, 1, 4, 1), (25, 28, 28, 4))
    for counts, leaf, tail, top_down, cascade, allow_tail in product(
        profiles, ((RET,), (NOOP, MOV, RET)), (False, True), (False, True), (False, True), (False, True),
    ):
        graphs, entries, calls, before, after, stats, output = probe.run_multiblock(tail, counts, leaf, top_down, cascade, allow_tail)
        actual = tuple(tuple((weight, tuple(project(row) for row in code), edges, preds)
                             for weight, code, edges, preds in graph) for graph in graphs)
        expected = predict(tail, counts, leaf, top_down, cascade, allow_tail)
        assert (actual, entries, calls, before, after, stats) == expected, (counts, leaf, tail, top_down, cascade, allow_tail, actual, expected)
        assert probe.function_order == ([2, 1, 0] if top_down else [0, 1, 2])
        requested, annotated, sites, callers, _ = stats
        unique = len({callee for _, _, callee in calls})
        assert output == (f"IBOT-INFO: Inlined {sites} call sites in {callers} functions.\n"
                          f"IBOT-INFO: Inlined {unique} unique callee functions.\n"
                          f"IBOT-INFO: Inlining saved {requested} (from BB execution count) or {annotated} (from call instruction profile) calls.\n")
        if not cascade:
            assert all(block < (1, 3, 1)[function] for function, block in probe.pops)
        totals.update(cases=1, function_visits=len(probe.function_order), heap_pops=len(probe.pops), instruction_visits=len(probe.visits),
                      clone_calls=sites, nested_copied_calls=sum(owner == 0 and callee == 2 for (owner, _), _, callee in calls),
                      new_owned_blocks=len(actual[0]) - 1, continuations=(len(actual[0]) == 4))
        digest.update(repr((actual, entries, calls, before, after, stats, probe.pops, probe.visits)).encode("ascii"))
        if counts == profiles[0] and leaf == (NOOP, MOV, RET) and allow_tail:
            witnesses.append(dict(tail_site=tail, top_down=top_down, cascade=cascade, calls=calls, remaining_entries=entries,
                                  profiles=[[(weight, edges) for weight, _, edges, _ in graph] for graph in actual],
                                  pops=probe.pops, report=output.rstrip()))
    return dict(comparison=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


def project(row):
    # Keep annotation types while discarding fixture allocation addresses.
    has_marker = False
    operands = []
    for kind, value in row.operands:
        operands.append((kind, value >> 56 if has_marker and kind == IMMEDIATE else value))
        has_marker = has_marker or kind == MARKER
    return row._replace(operands=tuple(operands))


def predict(tail, counts, leaf, top_down, cascade, allow_tail):
    weight, taken, fallthrough, leaf_count = counts
    entries = [100, taken + fallthrough, leaf_count]
    b_weights, b_misses = (entries[1], taken, fallthrough), (5, 3)
    sizes = {**ENCODED_SIZES, "JCC_1": 2}
    outer = Row("JMP_4" if tail else "CALL64pcrel32", 22,
                ((SYMBOL, ("source", 1)), (MARKER, 0), (IMMEDIATE, 0x50), (IMMEDIATE, 0x72)))
    if tail:
        outer = outer._replace(operands=(*outer.operands, (IMMEDIATE, 4)))
    nested = Row("CALL64pcrel32", 4, ((SYMBOL, ("source", 2)), (MARKER, 0), (IMMEDIATE, 0x72)))

    def branch(target):
        return Row("JCC_1", 17, ((SYMBOL, target), (IMMEDIATE, 5)))

    a_graph = ((weight, (MOV, outer) if tail else (MOV, outer, RET), (), ()),)
    b_body = (NOOP, nested, RET)

    def b_graph():
        head, first, second = b_weights
        first_miss, second_miss = b_misses
        return ((head, (ADD, branch(1)), ((1, first, first_miss), (2, second, second_miss)), ()),
                (first, b_body, (), (0,)), (second, (MOV, RET), (), (0,)))

    def c_graph():
        return ((entries[2], leaf, (), ()),)

    def summarize(graph):
        rows = tuple(row for _, code, _, _ in graph for row in code)
        return (sum(sizes[row.opcode] for row in rows) - int(len(graph) == 1 and rows[-1].opcode == "RET64"),
                any(row.opcode == "CALL64pcrel32" for row in rows))

    before = tuple(summarize(graph) for graph in (a_graph, b_graph(), c_graph()))
    requested = annotated = growth = 0
    calls = []

    def record_clone(host, slot, site, callee, count, size, annotation=0):
        nonlocal requested, annotated, growth
        charge, entries[callee] = inline_callee_charge(entries[callee], count)
        requested += charge
        annotated += annotation
        growth += size - 5
        calls.append(((host, slot), site, callee))

    for function in ((1, 0) if top_down else (0, 1)):
        if function == 1:
            if b_weights[1]:
                record_clone(1, 1, 4, 2, b_weights[1], before[2][0], annotation=10)
                b_body = (NOOP, *leaf)
            continue
        size, tail_only = summarize(b_graph())
        if weight in (0, UNKNOWN_COUNT) or tail_only and not (tail and allow_tail):
            continue
        original = entries[1]
        ratio = weight / original
        record_clone(0, 0, 22, 1, weight, size)
        left = entries[1] / original
        copied = tuple(int(count * ratio) for count in (*b_weights[1:], *b_misses))
        b_weights = tuple(int(count * left) for count in b_weights)
        b_misses = tuple(int(count * left) for count in b_misses)
        first, second, first_miss, second_miss = copied
        first_index = 1 if tail else 2
        head = (weight, (MOV, ADD, branch(first_index)), ((first_index, first, first_miss),
                                                         (first_index + 1, second, second_miss)), ())
        if tail:
            copied_call = b_body
            if tail_only:
                copied_call = (NOOP, nested._replace(operands=nested.operands[:2]), RET)
                if cascade and first:
                    record_clone(0, first_index, 4, 2, first, before[2][0])
                    copied_call = (NOOP, *leaf)
            a_graph = (head, (first, copied_call, (), (0,)), (second, (MOV, RET), (), (0,)))
        else:
            a_graph = (head, (weight, (RET,), (), (2, 3)), (first, b_body[:-1], ((1, first, 0),), (0,)),
                       (second, (MOV,), ((1, second, 0),), (0,)))
    graphs = (a_graph, b_graph(), c_graph())
    after = tuple(summarize(graph) for graph in graphs)
    stats = (requested & MASK64, annotated, len(calls), len({host for (host, _), _, _ in calls}), growth & MASK64)
    return graphs, tuple(entries), calls, before, after, stats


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
