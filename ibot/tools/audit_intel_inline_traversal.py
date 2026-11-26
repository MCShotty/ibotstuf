"""Replay the original inliner's call selection and traversal around clone results."""

import argparse
from collections import Counter
import hashlib
from itertools import permutations, product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX,
    UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_R14, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.inline_heap import InlineBlockHeap
from ibot.reference.inline_traversal import inline_call_eligible, inline_callee_charge
from .audit_intel_false_dep_callee_admission import LOCK, UNLOCK, RANGES as CALLEE_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL, IndexVectorProbe
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone import RANGES as CLONE_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_function_order import COOKIE, RANGES as ORDER_RANGES
from .audit_intel_split_profile_call_graph import METHODS as CALL_METHODS, RANGES as CALL_RANGES, write_profile_call_symbols
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, MASK64, OPCODE_COUNT, VTABLE, map_ranges


WORKER, CLONE, SUMMARY, CALL_SIZE, ANNOTATION = 0x3670E0, 0x3662D0, 0x368190, 0x366050, 0x35F320
ALLOW_TAIL, IGNORE_TRAMPOLINES, CASCADE = 0x2208CF0, 0x2208B30, 0x2208EB0
ALLOCATION_FREE, COUNT_NAME, CALL_PROFILE_NAME = 0x281290, 0x1EDF4A0, 0x1F4BD98
POP, VISIT = 0x3671C0, 0x367221
RANGES = {
    "per_function_inliner": (WORKER, 0x36780F),
    "construct_heap_from_layout": (0x369010, 0x3691DD),
    "adjust_heap_after_pop": (0x369610, 0x369719),
    "append_layout_to_heap_storage": (0x2B2D60, 0x2B2F37),
    "replace_heap_storage": (0x292330, 0x2923CA),
    "add_clone_to_heap_storage": (0xA0CC0, 0xA0E7B),
    "destroy_heap": (0x275A50, 0x275ABC),
    "candidate_refresh_early_reject": (SUMMARY, 0x368229),
    "candidate_refresh_empty_result": (0x36854E, 0x368578),
    "is_indirect_branch": (0x39A0E0, 0x39A0EB),
    "descriptor_is_indirect_branch": (0x2DB690, 0x2DB6AB),
    **{name: CALL_RANGES[name] for name in ("is_call_or_tail_call", "is_native_call", "has_tail_call_annotation",
                                            "read_plain_symbol_reference", "find_function_for_symbol")},
    **{name: CALLEE_RANGES[name] for name in ("callee_entry_ordinal", "entry_symbol_for_label")},
    **{name: CLONE_RANGES[name] for name in ("subtract_callee_count", "scale_block_profile")},
    "check_stack_cookie": ORDER_RANGES["check_stack_cookie"],
    "tail_inline_option": (0x211F58, 0x211F9F),
    "trampoline_option": (0x212178, 0x2121BF),
    "cascade_option": (0x212068, 0x2120AF),
}
METHODS = (*CALL_METHODS, (VTABLE, 0x40, 0x39A0E0), (ANALYSIS_VTABLE, 0x30, 0x2DB690))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    options = {}
    for name_site, default_site, read_site, value_address, expected in (
        (0x211F58, 0x211F98, 0x3673B9, ALLOW_TAIL, "inline-functions-with-sp-at-tailcall"),
        (0x212178, 0x2121B8, 0x36740B, IGNORE_TRAMPOLINES, "inline-ignore-trampolines"),
        (0x212068, 0x2120A8, 0x367546, CASCADE, "inline-cascade"),
    ):
        name = image.get_string_at_rva(rip_target(instructions[name_site], 1)).decode("ascii")
        assert name == expected and instructions[default_site].operands[1].imm == 1
        assert rip_target(instructions[default_site], 0) == rip_target(instructions[read_site], 0) == value_address
        options[name] = dict(rva=value_address, default=True)
    for table, slot, method in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + method
    for site, mnemonic, operands in (
        (0x367142, "call", "0x369010"), (0x3671FC, "call", "0x369610"),
        (0x3672B0, "call", "0x2ffc00"), (0x3673D1, "call", "0x30e470"),
        (0x3673E1, "call", "0x366050"), (0x367541, "call", "0x3662d0"),
        (0x367596, "call", "0xa0cc0"), (0x3676FF, "mov", "byte ptr [rax + 0x20], 1"),
        (0x36773A, "call", "0x2a14a0"), (0x3677BE, "call", "0x368190"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    assert rip_target(instructions[0x367452], 1) == COUNT_NAME and image.get_string_at_rva(COUNT_NAME) == b"Count"
    assert rip_target(instructions[0x36749D], 1) == CALL_PROFILE_NAME
    assert image.get_string_at_rva(CALL_PROFILE_NAME) == b"CallProfile"
    return dict(ranges=ranges, options=options, builder_methods=METHODS,
                fixtures=["decoded instruction slots, source counts, layout, symbols and candidates",
                          "call instruction size estimate and annotation lookup results",
                          "clone edits, returned cursor and block list",
                          "allocation, copy and lock services"])


class Site(NamedTuple):
    number: int
    form: str = "direct"
    target: int = 1
    count: int | None = None
    profile: tuple[int, ...] = ()


class CloneResult(NamedTuple):
    block: int
    index: int
    enqueue: tuple[int, ...]


class Program(NamedTuple):
    layout: tuple[int, ...]
    blocks: tuple[tuple[int, tuple[Site, ...]], ...]
    candidates: tuple[tuple[int, bool] | None, ...] = ((12, False), (24, False), None)
    callees: tuple[tuple[tuple[str, ...], ...], ...] = ((('RET64',),), (('RET64',),))
    results: dict[int, CloneResult] | None = None
    callee_counts: tuple[int, ...] = (100, 100)


TARGET_FUNCTION = (0, 1, 1, None, 2)
ADMISSION_FORMS = ("direct", "tail", "tail5", "indirect", "variant", "two_prime", "immediate", "jump", "nop")


def native_bucket(key, mask):
    value = 0xCBF29CE484222325
    for byte in key.to_bytes(8, "little"):
        value = ((value ^ byte) * 0x100000001B3) & MASK64
    return value & mask


class InlineTraversalProbe(IndexVectorProbe):
    stack_pointer = 0x5997808

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(0x5990000, 0x8000, UC_PROT_READ | UC_PROT_WRITE)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((COOKIE, COOKIE + 8), (0x1754140, 0x1754150)),
                   UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ALLOW_TAIL & -0x1000, 0x1000, UC_PROT_READ)
        for table, slot, method in METHODS:
            self.put(table + slot, "Q", method)
        for address, callback in (
            (CALL_SIZE, self.call_size), (ANNOTATION, self.annotation), (CLONE, self.clone),
            (ALLOCATION_FREE, self.release), (LOCK, self.lock), (UNLOCK, self.unlock),
        ):
            if not any(start <= address <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(address & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            self.machine.mem_write(address, b"\xc3")
            self.service_hooks[address] = self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        for address, callback in ((POP, self.pop), (VISIT, self.visit)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        self.opcodes = {self.opcode_name(i): i for i in range(OPCODE_COUNT)}

    def lock(self, uc, address, size, data):
        assert not self.locked and uc.reg_read(UC_X86_REG_RCX) == self.context + 0x328
        self.locked = True

    def unlock(self, uc, address, size, data):
        assert self.locked and uc.reg_read(UC_X86_REG_RCX) == self.context + 0x328
        self.locked = False

    def call_size(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.context
        uc.reg_write(UC_X86_REG_RAX, 5)

    def annotation(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER
        name, length = self.get(uc.reg_read(UC_X86_REG_R9), "2Q")
        site = self.sites[uc.reg_read(UC_X86_REG_R8)]
        output = uc.reg_read(UC_X86_REG_RDX)
        if name == COUNT_NAME:
            assert length == 5
            value = 0 if site.count is None else self.annotation_values[site.number][0]
        else:
            assert name == CALL_PROFILE_NAME and length == 11
            value = self.annotation_values[site.number][1]
        self.put(output, "2QB", value, 0, int(not value))
        uc.reg_write(UC_X86_REG_RAX, output)

    def clone(self, uc, address, size, data):
        stack = uc.reg_read(UC_X86_REG_RSP)
        callee, block_list = self.get(stack + 0x28, "2Q")
        block = self.block_ids[uc.reg_read(UC_X86_REG_R8)]
        instruction = uc.reg_read(UC_X86_REG_R9)
        site = self.sites[instruction]
        index = (instruction - self.instructions[block]) // 32
        result = (self.program.results or {}).get(site.number, CloneResult(block, index + 1, (block,)))
        target = self.functions.index(callee)
        self.clones.append((block, site.number, target))
        self.put_instruction(instruction, 0, self.opcodes["NOOP"], 0, site.number, ())
        if result.enqueue:
            rows = self.reserve(8 * len(result.enqueue))
            self.put(rows, f"{len(result.enqueue)}Q", *(self.blocks[i] for i in result.enqueue))
            self.put(block_list + 0x18, "Q2I", rows, len(result.enqueue), len(result.enqueue))
        output = uc.reg_read(UC_X86_REG_RDX)
        self.put(output, "2Q", self.blocks[result.block], self.instructions[result.block] + 32 * result.index)
        uc.reg_write(UC_X86_REG_RAX, output)

    def pop(self, uc, address, size, data):
        self.pops.append(self.block_ids[self.get(uc.reg_read(UC_X86_REG_RCX), "Q")[0]])

    def visit(self, uc, address, size, data):
        block = self.block_ids[uc.reg_read(UC_X86_REG_RSI)]
        site = self.sites[uc.reg_read(UC_X86_REG_R14)]
        self.visits.append((block, site.number))

    def write_sites(self, block, sites, expressions):
        instructions = self.reserve(len(sites) * 32) if sites else 0
        for index, site in enumerate(sites):
            opcode = {"tail": "JMP_4", "tail5": "JMP_4", "jump": "JMP_4",
                      "indirect": "CALL64r", "nop": "NOOP"}.get(site.form, "CALL64pcrel32")
            operands = {
                "nop": (), "indirect": ((REGISTER, 0x35),), "immediate": ((IMMEDIATE, 30),),
                "two_prime": ((SYMBOL, expressions[site.target]), (IMMEDIATE, 1)),
                "variant": ((SYMBOL, expressions[-1]),),
            }.get(site.form, ((SYMBOL, expressions[site.target]),))
            tag = {"tail": 4, "tail5": 5}.get(site.form)
            if tag:
                operands += ((MARKER, 0), (IMMEDIATE, (tag << 56) | 1))
            address = instructions + 32 * index
            self.put_instruction(address, self.reserve(16 * len(operands)) if operands else 0,
                                 self.opcodes[opcode], 0, site.number, operands)
            self.sites[address] = site
            count = self.reserve(8) if site.count is not None else 0
            if count:
                self.put(count, "Q", site.count)
            profile = self.reserve(16) if site.profile else 0
            if profile:
                entries = self.reserve(32 * len(site.profile))
                self.put(profile, "QI", entries, len(site.profile))
                for i, samples in enumerate(site.profile):
                    self.put(entries + 32 * i + 16, "Q", samples)
            self.annotation_values[site.number] = (count, profile)
        self.put(block, "3Q", instructions, instructions + 32 * len(sites), instructions + 32 * len(sites))
        return instructions

    def write_candidates(self, pass_state, candidates, mask):
        sentinel, buckets = self.reserve(0x28), self.reserve((mask + 1) * 16)
        self.put(pass_state + 8, "Q", sentinel)
        self.put(pass_state + 0x18, "Q", buckets)
        self.put(pass_state + 0x30, "Q", mask)
        mapped = [list() for _ in range(mask + 1)]
        nodes = {}
        for function, candidate in zip(self.functions, candidates, strict=True):
            if candidate is not None:
                node = nodes[function] = self.reserve(0x28)
                self.put(node + 0x10, "QIIB", function, 1, candidate[0], candidate[1])
                mapped[native_bucket(function, mask)].append(node)
        for i, group in enumerate(mapped):
            self.put(buckets + i * 16, "2Q", *((group[-1], group[0]) if group else (sentinel, sentinel)))
            for node, following in zip(group, (*group[1:], sentinel)):
                self.put(node + 8, "Q", following)
        return nodes

    def prepare(self, program, *, allow_tail, ignore_trampolines, cascade, mask):
        self.program = program
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.pops, self.visits, self.clones = [], [], []
        self.sites, self.annotation_values, self.locked = {}, {}, False
        self.context, self.pass_state = self.reserve(0x480), self.reserve(0x170)
        self.put(self.context + 0x3E8, "Q", BUILDER)
        self.functions = tuple(self.reserve(0x500) for _ in (0, *program.callees))
        self.host = self.functions[0]
        for function in self.functions:
            self.put(function + 0xA0, "Q", self.context)
        # Leave the pre-populated caller entry unchanged by candidate refresh.
        self.put(self.host + 0x105, "B", 1)
        self.candidate_nodes = self.write_candidates(self.pass_state, program.candidates, mask)
        symbols = write_profile_call_symbols(self, self.context, self.functions, TARGET_FUNCTION)
        expressions = tuple(self.reserve(0x20) for _ in (*symbols, 0))
        for expression, symbol in zip(expressions, (*symbols, symbols[1]), strict=True):
            self.put(expression, "B3xIQQ", 2, int(expression == expressions[-1]), 0, symbol)
        self.blocks = tuple(self.reserve(0x100) for _ in program.blocks)
        self.block_ids = {pointer: index for index, pointer in enumerate(self.blocks)}
        instructions = []
        for block, (count, sites) in zip(self.blocks, program.blocks, strict=True):
            self.put(block + 0x68, "Q", self.host)
            self.put(block + 0x98, "Q", count)
            instructions.append(self.write_sites(block, sites, expressions))
        self.instructions = tuple(instructions)
        layout = self.reserve(len(program.layout) * 8) if program.layout else 0
        if layout:
            self.put(layout, f"{len(program.layout)}Q", *(self.blocks[i] for i in program.layout))
        self.put(self.host + 0x410, "QII", layout, len(program.layout), len(program.layout))
        for function, body, entry in zip(self.functions[1:], program.callees, program.callee_counts, strict=True):
            owned = self.reserve(8 * len(body))
            self.put(function + 0x3E0, "Q2I", owned, len(body), len(body))
            self.put(function + 0x1A8, "Q", entry)
            for i, opcodes in enumerate(body):
                block, code = self.reserve(0x100), self.reserve(32 * len(opcodes))
                self.put(owned + i * 8, "Q", block)
                self.put(block, "3Q", code, code + 32 * len(opcodes), code + 32 * len(opcodes))
                self.put(block + 0x98, "Q", entry)
                for j, opcode in enumerate(opcodes):
                    self.put_instruction(code + 32 * j, 0, self.opcodes[opcode], 0, 0, ())
        callee = self.functions[1]
        primary, entries, tree, label = (self.reserve(size) for size in (8, 128, 0x100, 0x20))
        self.put(callee + 0x30, "QI", primary, 1)
        self.put(primary, "Q", symbols[1])
        self.put(callee + 0xE0, "Q3I", entries, 1, 0, 8)
        for i in range(8):
            self.put(entries + 16 * i, "2Q", MASK64 - 0xFFF, 0)
        self.put(entries + (((label ^ (label >> 5)) >> 4) & 7) * 16, "2Q", label, symbols[2])
        put_address_tree(self, tree, ((0, label),))
        self.put(callee + 0x2E0, "Q", tree)
        self.put(BUILDER + 0xDA, "B", 0)
        for flag, enabled in ((ALLOW_TAIL, allow_tail), (IGNORE_TRAMPOLINES, ignore_trampolines), (CASCADE, cascade)):
            self.put(flag, "B", int(enabled))

    def traverse(self, program, options, *, mask):
        self.prepare(program, **options, mask=mask)
        allocations = self.allocations.copy()
        result = self.call(WORKER, ((UC_X86_REG_RCX, self.pass_state), (UC_X86_REG_RDX, self.host)), count=400_000)
        assert not self.locked and self.allocations == allocations
        counts = tuple(self.get(function + 0x1A8, "Q")[0] for function in self.functions[1:])
        node = self.candidate_nodes.get(self.host)
        return (result, self.pops, self.visits, self.clones, counts, bool(node and self.get(node + 0x20, "B")[0]),
                *(self.get(self.pass_state + offset, "Q")[0] for offset in (0x100, 0x108, 0x110, 0x120)))


def expected_traversal(program, *, allow_tail, ignore_trampolines, cascade):
    counts = dict(enumerate(count for count, _ in program.blocks))
    heap = InlineBlockHeap(program.layout, counts)
    entries = list(program.callee_counts)
    popped, visited, clones = [], [], []
    consumed = set()
    host_restricted = bool(program.candidates[0] and program.candidates[0][1])
    total_charge, annotated, growth = 0, 0, 0
    while heap:
        block, index = heap.pop(), 0
        popped.append(block)
        while index < len(program.blocks[block][1]):
            site = program.blocks[block][1][index]
            visited.append((block, site.number))
            form = "nop" if site.number in consumed else site.form
            tail = form in ("tail", "tail5")
            function = TARGET_FUNCTION[site.target]
            candidate = program.candidates[function] if function is not None else None
            trampoline = function in (1, 2) and program.callees[function - 1] in ((('JMP64r',),), (('JMP64m',),))
            if not inline_call_eligible(
                call_or_tail=form not in ("nop", "jump"), prime_operands=2 if form == "two_prime" else 1,
                plain_symbol=form not in ("indirect", "variant", "immediate"), callee=function,
                entry_ordinal=int(site.target == 2), caller=0, candidate=candidate, tail_site=tail,
                block_count=counts[block], allow_stack_at_tail=allow_tail, ignore_trampolines=ignore_trampolines,
                trampoline=trampoline,
            ):
                index += 1
                continue
            clones.append((block, site.number, function))
            consumed.add(site.number)
            result = (program.results or {}).get(site.number, CloneResult(block, index + 1, (block,)))
            if cascade:
                for clone in result.enqueue:
                    heap.push(clone)
            block, index = result.block, result.index
            host_restricted |= candidate[1] and program.candidates[0] is not None
            charge, entries[function - 1] = inline_callee_charge(entries[function - 1], counts[block])
            total_charge += charge
            annotated += sum(site.profile) if site.count is None else site.count
            growth += candidate[0] - 5
    return (int(bool(clones)), popped, visited, clones, tuple(entries), host_restricted,
            total_charge & MASK64, annotated & MASK64, len(clones), growth & MASK64)


def compare(image):
    probe = InlineTraversalProbe(image)
    totals, witnesses = Counter(), []

    def verify(program, allow, ignore, cascade, mask):
        options = dict(allow_tail=allow, ignore_trampolines=ignore, cascade=cascade)
        expected = expected_traversal(program, **options)
        actual = probe.traverse(program, options, mask=mask)
        assert actual == expected, (program, options, actual, expected)
        _, pops, visits, clones, _, _, _, _, _, _ = actual
        totals.update(cases=1, popped_blocks=len(pops), instruction_visits=len(visits), cloned_calls=len(clones))
        return actual

    shapes = ((('RET64',),), (('JMP_4',),), (('JMP64r',),), (('JMP64m',),),
              (('NOOP', 'JMP64r'),), (('JMP64r',), ('RET64',)))
    for form, candidate, shape, count, allow, ignore in product(
        ADMISSION_FORMS, (None, (19, False), (2, True)), shapes, (0, UNKNOWN_COUNT, 27), (False, True), (False, True),
    ):
        site = Site(7, form, count=0, profile=(98,))
        program = Program((0,), ((count, (site,)),), ((12, False), candidate, None), (shape, shapes[0]))
        verify(program, allow, ignore, True, 0)
    for target, mask, cascade, host_candidate in product(range(5), (0, 7), (False, True), (None, (6, False))):
        program = Program((0,), ((24, (Site(8, "tail", target, profile=(3, 11)),)),),
                          (host_candidate, (6, True), (24, False)), callee_counts=(11, UNKNOWN_COUNT))
        verify(program, True, True, cascade, mask)
    for layout, cascade, hot, mask in product(permutations(range(3)), (False, True), (27, 47), (0, 7)):
        blocks = (
            (47, (Site(1, "nop"), Site(22, count=14, profile=(91,)), Site(15, profile=(5, 3)))),
            (hot, (Site(4, "tail5", 4, profile=(7, 11)), Site(6, "nop"))),
            (UNKNOWN_COUNT, (Site(18),)),
            (12, (Site(33), Site(44, "tail", 4, count=9))),
            (50, (Site(39, "direct", 4),)),
        )
        program = Program(layout, blocks, ((12, False), (5, False), (8, True)),
                          results={22: CloneResult(3, 0, (0, 3, 4))})
        actual = verify(program, True, True, cascade, mask)
        if layout == (0, 1, 2) and mask == 0:
            witnesses.append(dict(cascade=cascade, competing_block_count=hot, popped_blocks=actual[1],
                                  cloned_calls=actual[3], remaining_callee_counts=actual[4],
                                  requested_count=actual[6], annotation_count=actual[7]))
    verify(Program((), ()), True, True, True, 7)
    return dict(comparisons=dict(totals), traversal_witnesses=witnesses)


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
