"""Replay how Intel's vectorizer scans and screens decoded self-loops."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from typing import NamedTuple

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.vectorization import CandidateInstruction, LoopSelection, SIGNATURE_OPCODES, select_loop_candidates
from .audit_intel_icp_index_vector import REGISTER, SYMBOL
from .audit_intel_icp_method_pairing import RANGES as TREE_RANGES
from .audit_intel_inline_clone_worker import InlineCloneProbe, Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_profile_call_graph import (
    LOCK, METHODS, RANGES as CALL_RANGES, UNLOCK, write_profile_call_symbols,
)
from .audit_intel_vectorizer_signature import SIGNATURE, VectorizerSignatureProbe
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


COLLECT, COLLECT_ABSTRACT, CHECK_CALLEE = 0x33F8D0, 0x33E4D0, 0x33F450
DIRECT, INDIRECT = 0x454, 0x455
INITIAL_CHECK, SECOND_CHECK = 0x33FC8E, 0x33FF3C
RANGES = {
    "select_self_loop_candidates": (COLLECT, 0x34010A),
    "destroy_opcode_tree": (0x9CF70, 0x9CFC3),
    "destroy_callee_tree": (0x2AF150, 0x2AF1A5),
    "destroy_abstract_candidates": (0x331730, 0x3317DB),
}


class Call(NamedTuple):
    target: int | None
    variant: bool = False
    indirect: bool = False

    def as_instruction(self):
        callee = None if self.variant or self.indirect else self.target
        return CandidateInstruction(INDIRECT if self.indirect else DIRECT, True, callee)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x33F91C, "call", "0x33e4d0"), (0x33F990, "cmp", "qword ptr [r15], r13"),
        (0x33FB6D, "call", "qword ptr [rax + 0xe0]"), (0x33FBB9, "call", "0x2ffc00"),
        (0x33FC82, "inc", "r15"), (0x33FC89, "call", "0x33f450"),
        (0x33FE70, "call", "qword ptr [rax + 0x360]"), (0x33FF37, "call", "0x33f450"),
        (0x33FFE5, "mov", "qword ptr [rbx + 8], r14"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, original_x86_signature="vectorizer-signature.json",
                fixtures=["decoded CFGs and symbol-to-function map", "abstract-analysis initialization",
                          "callee-analysis answers", "runtime allocation, copying, and lock services"])


class VectorizerCandidateProbe(VectorizerSignatureProbe, InlineCloneProbe):
    emulation_budget = 120_000

    def __init__(self, image):
        super().__init__(image)
        call_code = (CALL_RANGES["read_plain_symbol_reference"], CALL_RANGES["find_function_for_symbol"])
        support = (*RANGES.values(), TREE_RANGES["insert_mapping_node"], *call_code)
        map_ranges(self.machine, image, support, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for table, slot, method in METHODS:
            self.put(table + slot, "Q", method)
        self.put(VTABLE + 0x360, "Q", SIGNATURE)
        for site, callback in ((COLLECT_ABSTRACT, self.prepare_abstract), (CHECK_CALLEE, self.check_callee),
                               (LOCK, self.lock), (UNLOCK, self.unlock)):
            map_ranges(self.machine, image, ((site, site + 1),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.read_histogram, begin=SIGNATURE, end=SIGNATURE)

    def lock(self, uc, address, size, data):
        assert not self.locked and uc.reg_read(UC_X86_REG_RCX) == self.context + 0x328
        self.locked = True

    def unlock(self, uc, address, size, data):
        assert self.locked and uc.reg_read(UC_X86_REG_RCX) == self.context + 0x328
        self.locked = False

    def prepare_abstract(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.state and uc.reg_read(UC_X86_REG_R8) == self.functions[0]
        assert self.get(uc.reg_read(UC_X86_REG_RDX), "3Q") == (0, 0, 0)
        self.abstract_calls += 1

    def check_callee(self, uc, address, size, data):
        caller, = self.get(uc.reg_read(UC_X86_REG_RSP), "Q")
        assert caller in (INITIAL_CHECK, SECOND_CHECK) and uc.reg_read(UC_X86_REG_RCX) == self.state
        callee = self.functions.index(uc.reg_read(UC_X86_REG_RDX))
        recheck = caller == SECOND_CHECK
        self.callee_checks.append((recheck, callee))
        uc.reg_write(UC_X86_REG_RAX, int(callee in (self.recheck if recheck else self.eligible)))

    def read_histogram(self, uc, address, size, data):
        output = uc.reg_read(UC_X86_REG_RDX)
        sentinel, size = self.get(output, "2Q")

        def walk(node):
            if node != sentinel:
                left, _, right = self.get(node, "3Q")
                yield from walk(left)
                yield self.get(node + 0x20, "2Q")
                yield from walk(right)

        counts = tuple(walk(self.get(sentinel + 8, "Q")[0]))
        assert len(counts) == size
        self.histograms.append(counts)

    def prepare_bodies(self, bodies, predecessors, order, profile):
        self.context, self.state = self.reserve(0x480), self.reserve(0x30)
        self.functions = tuple(self.reserve(0x500) for _ in range(3))
        self.blocks = tuple(self.reserve(0xD0) for _ in bodies)
        owned = self.reserve(max(8, 8 * len(order)))
        self.put(self.context + 0x3E8, "Q", BUILDER)
        self.put(self.functions[0] + 0xA0, "Q", self.context)
        self.put(self.functions[0] + 0x1A8, "Qf", profile, 1.0)
        self.put(self.functions[0] + 0x3E0, "QII", owned, len(order), len(order))
        self.put(owned, f"{len(order)}Q", *(self.blocks[i] for i in order))
        symbols = write_profile_call_symbols(self, self.context, self.functions, (0, 1, 2, None))
        for block, body, preds in zip(self.blocks, bodies, predecessors, strict=True):
            storage = self.reserve(max(8, len(preds) * 8))
            self.put(block + 0x18, "QII", storage, len(preds), len(preds))
            self.put(storage, f"{len(preds)}Q", *(self.blocks[i] for i in preds))
            self.put(block + 0x98, "Q", profile)
            rows = []
            for i, instruction in enumerate(body):
                operands = ()
                if isinstance(instruction, Call):
                    opcode = instruction.as_instruction().opcode
                    if instruction.indirect:
                        operands = ((REGISTER, 0x33),)
                    else:
                        expression = self.reserve(0x20)
                        target = symbols[3 if instruction.target is None else instruction.target]
                        self.put(expression, "B3xIQQ", 2, instruction.variant, 0, target)
                        operands = ((SYMBOL, expression),)
                else:
                    opcode = instruction
                rows.append(Row(self.opcode_name(opcode), 0x1000 + i, operands))
            self.write_block_code(block, rows, 0)

    def replay(self, bodies, predecessors, order, profile, eligible, recheck, old_result):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.histograms, self.callee_checks, self.abstract_calls = [], [], 0
        self.eligible, self.recheck, self.locked = eligible, recheck, False
        self.prepare_bodies(bodies, predecessors, order, profile)
        selected = self.collect(old_result)
        assert self.abstract_calls == 1
        return selected

    def collect(self, old_result, shared_vector=0):
        output = self.reserve(0x18)
        old_storage = self.reserve(8) if old_result else 0
        if old_result:
            self.put(old_storage, "Q", self.blocks[-1])
            self.put(output, "3Q", old_storage, old_storage + 8, old_storage + 8)
        before = self.allocations.copy()
        old_shared = self.get(shared_vector, "Q")[0] if shared_vector else 0
        result = self.call(COLLECT, ((UC_X86_REG_RCX, self.state), (UC_X86_REG_RDX, self.functions[0]),
                                     (UC_X86_REG_R8, output)), count=self.emulation_budget)
        assert result in (0, 1) and not self.locked
        start, end, capacity = self.get(output, "3Q")
        assert start <= end <= capacity
        if result:
            assert start != old_storage and start in self.allocations
            assert self.allocations[start] == capacity - start
            if old_storage:
                del before[old_storage]
            before[start] = capacity - start
            selected = tuple(self.blocks.index(block) for block in self.get(start, f"{(end - start) // 8}Q"))
        else:
            assert (start, end, capacity) == ((old_storage, old_storage + 8, old_storage + 8) if old_result else (0, 0, 0))
            selected = ()
        if shared_vector:
            storage, _, limit = self.get(shared_vector, "3Q")
            if storage != old_shared:
                if old_shared:
                    del before[old_shared]
                before[storage] = limit - storage
        assert self.allocations == before
        return LoopSelection(selected, tuple(self.histograms), tuple(self.callee_checks))


def programs():
    signature = tuple(opcode for opcode in SIGNATURE_OPCODES if opcode != DIRECT)
    calls = (Call(1),) * 3
    with_calls = (*signature, *calls)
    variants = {
        "exact": with_calls,
        "extra_call": (*with_calls, Call(1)),
        "two_calls": (*signature, *calls[:2]),
        "two_callees": (*signature, *calls[:2], Call(2)),
        "unregistered": (*signature, *calls[:2], Call(None)),
        "indirect": (*signature, *calls[:2], Call(None, indirect=True)),
        "symbol_variant": (*signature, *calls[:2], Call(1, variant=True)),
        "recursive": (*signature, *calls[:2], Call(0)),
        "missing_group": (*signature[1:], *calls),
        "extra_opcodes": (*with_calls, 0xB04, 0x9F1),
    }
    for name, rows in variants.items():
        yield name, ((0xB04,), rows)
    yield "split_groups", ((*signature[:6], *calls[:2]), (*signature[6:], calls[2]))
    yield "retained_then_empty", (with_calls, ())
    yield "retained_then_extra_calls", (with_calls, calls)
    yield "rejected_contributes_to_later_block", ((*with_calls, Call(None)), (0xB04,))


def compare(probe):
    totals, witnesses = Counter(), []
    eligibility = (({1, 2}, {1, 2}), ({2}, {1, 2}), ({1, 2}, {2}))
    for (name, bodies), order, self_copies, profile, (eligible, recheck), old_result in product(
        programs(), ((0, 1), (1, 0)), ((0, 0), (0, 1), (1, 1), (1, 2)),
        (0, 29_999, 30_000, UNKNOWN_COUNT), eligibility, (False, True),
    ):
        predecessors = ((1, *(0,) * self_copies[0]), (0, *(1,) * self_copies[1]))
        instructions = tuple(tuple(row.as_instruction() if isinstance(row, Call) else CandidateInstruction(row)
                                   for row in body) for body in bodies)
        expected = select_loop_candidates(instructions, predecessors, order, eligible, recheck)
        actual = probe.replay(bodies, predecessors, order, profile, eligible, recheck, old_result)
        assert actual == expected, (name, order, self_copies, profile, eligible, recheck, actual, expected)
        totals.update(cases=1, admitted_functions=bool(actual.blocks), admitted_blocks=len(actual.blocks),
                      signature_checks=len(actual.histograms), initial_callee_checks=sum(not late for late, _ in actual.callee_checks),
                      final_callee_checks=sum(late for late, _ in actual.callee_checks),
                      returned_existing_vector=old_result and not actual.blocks)
        if (name in ("split_groups", "rejected_contributes_to_later_block", "retained_then_empty") and profile == 30_000
                and self_copies == (1, 1) and len(eligible) == len(recheck) == 2 and not old_result):
            witnesses.append(dict(case=name, block_order=order, admitted=actual.blocks,
                                  signature_checks=len(actual.histograms), callee_checks=actual.callee_checks))
    return dict(totals=dict(totals), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerCandidateProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
