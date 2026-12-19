"""Trace a one-sample change in a promoted indirect call inside a profiled native loop."""

import argparse
from collections import Counter
from dataclasses import astuple, replace
import gc
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from ibot.reference.profile_records import BRANCH, U64_MAX, attach_section
from ibot.reference.promotion import CallPromotionLayout, ProfiledEdge, TargetProfile, call_promotion_candidates, fix_call_promotion_layout
from . import audit_intel_false_dep_admission as dep
from . import audit_intel_icp_call_cfg as cfg
from .audit_intel_decoded_call_promotion import call_operands, profile_records, select_targets
from .audit_intel_false_dep_loop_dispatch import run_dispatch
from .audit_intel_guard_address_annotation import GuardAnnotationProbe
from .audit_intel_icp_call_candidates import CALL_PROFILE_TAG
from .audit_intel_icp_index_vector import DESTINATIONS, OPERANDS, SOURCE, SYMBOL
from .audit_intel_icp_profile_attachment import FIRST_SYMBOL, SECOND_SYMBOL, expected_profile
from .audit_intel_icp_profile_matching import FUNCTION_ADDRESS
from .audit_intel_icp_source_rewrite import BLOCK, RewriteProbe, located, with_offset
from .audit_intel_icp_target_vector import compare_blocks
from .audit_intel_icp_targets import TargetSelectorProbe
from .audit_intel_native_decoded_module import lift_instruction
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_promoted_fallback_split import PromotedLayoutProbe, materialized_headers
from .audit_intel_promotion_guard_execution import TARGETS
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import OPCODE_COUNT, map_ranges
from .audit_package_block_counts import BlockCountProbe
from .audit_package_transfer_profiles import NativeTransferProbe


ENTRIES = 100
RANGES = {
    "backedge_threshold": (0x376F69, 0x376F7D),
    "accept_zero_count_call_block": (0x376ABF, 0x376AE0),
    "check_operand_count_and_symbol": (0x376B1E, 0x376B35),
    "caller_rejects_unresolved_indirect_call": (0x37709A, 0x3770B0),
}


class LoopRepair(cfg.CallCfgProbe):
    def seed(self, block_count, targets, generated, tail, by_target, continuation_profile=None):
        assert not tail and by_target and continuation_profile is None
        super().seed(block_count, targets, generated, tail, by_target, None)
        source, exit_block = cfg.block(0), cfg.block(cfg.EXISTING_TARGET)
        # The indirect call's source block ends in a conditional backedge and falls through to RET.
        self.put(source + 0x180, "2Q", source, exit_block)
        self.put(source + 0x200, "4Q", block_count - ENTRIES, 0, ENTRIES, 0)
        self.put(source + 0x30, "I", 2)
        self.put(source + 0x40, "I", 2)
        for successor in (source, exit_block):
            self.put(successor + 0x100, "Q", source)
            self.put(successor + 0x20, "I", 1)


class CountedCaller(PromotedLayoutProbe):
    heap_size = 0x40000

    def setup(self, builder, built, rewritten, repair, admitted, top_down):
        result, blocks, symbols, helpers = super().setup(builder, built, rewritten, repair, admitted, top_down)
        # In the enclosing function the preheader executes once per entry, separately from the call site.
        self.put(blocks[0] + 0x98, "Q", ENTRIES)
        self.put(self.functions[0] + 0x1A8, "Q", ENTRIES)
        for owner in self.functions:
            for block in self.vector(owner + 0x3E0):
                self.put(block + 0x90, "2I", *self.initial_alignment)
                if owner != self.functions[0]:
                    self.put(block + 0xBC, "I2B", *self.headers[0])
        return result, blocks, symbols, helpers


def decode_loop(decoder, call, loop_code=b""):
    # jmp head; head: call through operand; sub r8,1; jne head; ret
    suffix = loop_code + bytes.fromhex("4983e801")
    delta = -(len(call) + len(suffix) + 2)
    program = b"\xeb\x00" + call + suffix + bytes((0x75, delta & 255, 0xc3))
    decoder.load(program)
    instructions, offset = [], 0
    while offset < len(program):
        status, row = decoder.decode(offset, len(program) - offset, FUNCTION_ADDRESS)
        assert status == 0 and row.size
        instructions.append(row)
        offset += row.size
    preheader, site, *body, backedge, exit_block = instructions
    assert preheader.target == site.address == backedge.target and exit_block.address == backedge.address + backedge.size
    return program, (preheader, site, *body, backedge, exit_block)


def profile_site(image, decoded, registers, backedges, extra_sample):
    preheader, site = decoded[:2]
    latch = decoded[-2]
    visits = ENTRIES + backedges
    first = visits * 3 // 5
    raw = (first, visits - first + extra_sample, 0)
    head_offset = site.address - FUNCTION_ADDRESS
    rows = profile_records(preheader.address - FUNCTION_ADDRESS, head_offset, ENTRIES, raw, True)
    rows += ((0, 0, latch.address - FUNCTION_ADDRESS, head_offset, backedges, 0),)
    samples = BlockCountProbe(image)
    section = b"".join(BRANCH.pack(*entry) for entry in rows)
    actual = samples.attach(section, b"", (FUNCTION_ADDRESS,), 0, FUNCTION_ADDRESS, 0x10000)
    assert actual == attach_section(rows, (), (FUNCTION_ADDRESS,), 0, FUNCTION_ADDRESS, 0x10000)
    count = samples.incoming_count(site.address, 0, True)
    assert count == visits
    opcode, operands = call_operands(site, registers)
    matcher = NativeTransferProbe(image)
    matcher.load_profile(samples)
    matcher.reset_attachment()
    expected = expected_profile(tuple((dst, pair[0]) for dst, pair in actual[0][site.address].items()))
    assert matcher.match((opcode, operands, None, "indirect"), head_offset) == {CALL_PROFILE_TAG: expected}
    candidates = matcher.collect_attached(False)
    assert candidates == call_promotion_candidates(expected)
    selected, reason = select_targets(TargetSelectorProbe(image), candidates, count)
    assert reason == "frequency" and tuple(r.symbol for r in selected) == (FIRST_SYMBOL, SECOND_SYMBOL)
    return (opcode, operands), rows, selected


def embed_loop(native, rewritten, decoder_rows, outer_labels, flow, opcodes, registers, to_symbol):
    entry, exit_row = decoder_rows[0], decoder_rows[-1]
    n = len(native)
    exit_id = n + 1
    # Preserve native group order after adding the decoded preheader and exit.
    def enclosing(group):
        return exit_id if group == cfg.EXISTING_TARGET else group + 1

    def decoded_mc(row):
        lifted = lift_instruction(row, registers)
        ops = tuple((k, to_symbol if k == SYMBOL else v) for k, v in lifted.operands)
        return opcodes[lifted.opcode], lifted.location, ops

    extended = ((outer_labels[0], ()), *native, (outer_labels[1], ()))
    code = ((decoded_mc(entry),), *rewritten, (decoded_mc(exit_row),))
    inserted = (1, *(enclosing(i) for i in flow.inserted_blocks), exit_id)
    visits = dict(zip(flow.inserted_blocks, flow.block_counts, strict=True))[flow.continuation]
    edges = (ProfiledEdge(0, 1, ENTRIES, 0), *(replace(e, source=enclosing(e.source), target=enclosing(e.target))
                                               for e in flow.added_edges))
    plan = CallPromotionLayout(inserted, (visits, *flow.block_counts, ENTRIES), edges, enclosing(flow.continuation))
    return extended, code, plan


def replay(image, form, backedges, extra_sample, relative, *, loop_code=b"", after_admission=None):
    decoder = NativeX86Decoder(image)
    names = decode_aliases(image)[0]
    regs = {name: i for i, name in enumerate(names)}
    program, decoded = decode_loop(decoder, bytes.fromhex(form), loop_code)
    _, site, *body_rows, latch, _exit = decoded
    (opcode, operands), records, selected = profile_site(image, decoded, {s.lower(): i for s, i in regs.items()},
                                                         backedges, extra_sample)
    count = ENTRIES + backedges
    builder = GuardAnnotationProbe(image)
    opcodes = {builder.opcode_name(i): i for i in range(OPCODE_COUNT)}
    builder.put_instruction(SOURCE, OPERANDS, opcode, 0, site.address, operands)
    targets = ((DESTINATIONS, 0), (DESTINATIONS + 0x40, 0))
    native = builder.run_targets(targets, (), relative)
    compare_blocks(builder, native, targets, operands, (), tail=False, relative=relative, location=site.address)
    head_ref = builder.reserve(0x20)
    builder.put(head_ref, "B7xQQ", 2, 0, native[0][0])
    lifted = tuple(lift_instruction(row, regs) for row in body_rows)
    jcc = lift_instruction(latch, regs)
    suffix = (*((opcodes[row.opcode], row.operands) for row in lifted),
              (opcodes[jcc.opcode], ((SYMBOL, head_ref), jcc.operands[1])))
    generated = tuple((label, tuple((opcodes[name], tuple((k, v & U64_MAX) for k, v in ops))
                             for name, _, _, ops in instructions)) for label, instructions in native)
    rewriter = RewriteProbe(image)
    # Use the original constructor's two stores for the source blocks that predate promotion.
    source_stores = ((0x2C5ECA, 0x2C5ED5), (0x2C5F17, 0x2C5F20))
    map_ranges(rewriter.machine, image, source_stores, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    rewriter.machine.reg_write(x86.UC_X86_REG_RBX, BLOCK)
    for start, end in source_stores:
        rewriter.machine.emu_start(start, end, count=1)
    offset = site.address - FUNCTION_ADDRESS
    first, rest, body = rewriter.rewrite("call", (), suffix, offset, 0, transfer=(opcode, operands), generated=generated)
    rewritten = (first, *rest)
    expected = [located(with_offset(rows, offset), 0x900 + 0x10 * i) for i, rows in enumerate(body)]
    expected[-1] += located(suffix, 0x101)
    assert tuple(expected) == rewritten
    weights = tuple(TargetProfile(r.count, r.misses) for r in selected)
    groups = tuple(range(1, len(native)))
    fixer = LoopRepair(image)
    flow = fixer.layout(count, weights, groups, False, continuation_profile=None)
    original = fix_call_promotion_layout(0, count, weights, groups)
    moved = (ProfiledEdge(flow.continuation, 0, backedges, 0), ProfiledEdge(flow.continuation, cfg.EXISTING_TARGET, ENTRIES, 0))
    assert flow == replace(original, added_edges=(*moved, *original.added_edges))
    for successor in (0, cfg.EXISTING_TARGET):
        prev, size = fixer.get(cfg.block(successor) + 0x18, "QI")
        assert cfg.block(flow.continuation) in fixer.get(prev, f"{size}Q")
    outer_labels = tuple(builder.reserve(0x28) for _ in range(2))
    extended, code, plan = embed_loop(native, rewritten, decoded, outer_labels, flow, opcodes, regs, head_ref)
    attributes = materialized_headers(rewriter)
    assert attributes[0] == (0, 1, 1)
    headers = (attributes[0], *attributes, attributes[0])
    p = CountedCaller(image, headers)
    p.initial_alignment = rewriter.get(BLOCK + 0x90, "2I")
    assert p.initial_alignment == (1, 0)
    graph, _, _, symbols = p.run_promoted(builder, extended, code, plan, selected, False)
    order = p.order_caller(symbols)
    owners = {p.get(o - 8, "Q")[0]: o for o in p.functions}
    owned = p.vector(p.functions[0] + 0x3E0)
    fallback, = [i for i, (_, rows, _, _) in enumerate(graph) if any(r.opcode in ("CALL64r", "CALL64m") for r in rows)]
    assert graph[fallback][0] == extra_sample
    calls, gates = [], []

    def observe(vm, pc, _size, _data):
        if pc == dep.CALL_FORM:
            block = vm.reg_read(x86.UC_X86_REG_RDX)
            instruction = vm.reg_read(x86.UC_X86_REG_R8)
            calls.append((owned.index(block), p.get(block + 0x98, "Q")[0], p.opcode_name(p.get(instruction, "I")[0])))
        else:
            gates.append(pc)

    sites = (dep.CALL_FORM, 0x376AD2, 0x376B22, 0x376B2F, dep.RESOLVE_CALL, dep.REJECT)
    hooks = [p.machine.hook_add(UC_HOOK_CODE, observe, begin=pc, end=pc) for pc in sites]
    try:
        outcome = run_dispatch(p, image, p.context, owners)
    finally:
        for hook in hooks:
            p.machine.hook_del(hook)
    forest, = dict(outcome["forests"])[FUNCTION_ADDRESS]
    assert forest["header"] == 1 and forest["counts"] == (backedges, ENTRIES, ENTRIES)
    assert fallback in forest["members"] and not forest["children"]
    assert not set(forest["members"]) & {0, len(owned) - 1}
    assert bool(calls) == (backedges >= 10_000) and bool(outcome["reached_graph"]) == (backedges >= 10_000 and not extra_sample)
    if calls:
        assert calls == [(fallback, extra_sample, "CALL64r" if form == "ffd0" else "CALL64m")]
        expected_gates = [0x376AD2] if not extra_sample else (
            [0x376B22, 0x376B2F, dep.REJECT] if form == "ffd0" else [0x376B22, dep.REJECT])
        assert gates == expected_gates
    else:
        assert not gates
    record = dict(source_bytes=program.hex(), relative=relative, call=form, entries=ENTRIES, backedges=backedges,
                extra_target_sample=extra_sample, raw_branch_records=records, selected_counts=[r.count for r in selected],
                charged_inline_counts=[graph[i][0] for i, (_, rows, _, _) in enumerate(graph)
                                       if any(r.opcode == "MOV32ri" for r in rows)],
                transferred_continuation_edges=[astuple(e) for e in moved], fallback_block=fallback, fallback_count=graph[fallback][0],
                ordered_blocks=order, original_loop=forest, instruction_checks=calls, executed_checks=gates,
                reached_dependency_graph=bool(outcome["reached_graph"]))
    if after_admission is not None:
        source_symbols = {sym: TARGETS[row.symbol] for sym, row in zip(symbols[1:], selected, strict=True)}
        after_admission(p, owners, source_symbols, record)
    return record


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert code[0x376AC7].mnemonic == "mov" and code[0x376AD2].op_str == "al, 1"
    assert code[0x376B1E].op_str == "r9d, 1" and code[0x376B2C].op_str == "byte ptr [rax], 5"
    cases, totals = [], Counter()
    for form in ("ffd0", "ff5020"):
        for relative in (False, True):
            for backedges in (9_999, 10_000):
                for extra in (0, 1):
                    row = replay(image, form, backedges, extra, relative)
                    cases.append(row)
                    totals.update(cases=1, below_threshold=backedges < 10_000, reached_graph=row["reached_dependency_graph"],
                                  rejected_indirect=bool(row["instruction_checks"]) and not row["reached_dependency_graph"])
                    gc.collect()
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, fixtures=[
        "native-decoded loop with a separate entry, postcall counter, conditional backedge and exit",
        "two symbolized fixture leaf targets, original guard rewrite and both outgoing edge profiles transferred natively",
        "supplied initial block containers and private leaf definitions; trace ends at graph construction or rejection",
    ], totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
