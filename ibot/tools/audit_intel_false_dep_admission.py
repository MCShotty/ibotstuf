"""Replay Intel's false-dependency profile and owned-block admission checks."""

import argparse
from dataclasses import replace
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R14, UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.false_dependencies import DEFAULT_OPTIONS, false_dependency_call_form, false_dependency_profile_eligible
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL, IndexVectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, VTABLE, map_ranges


ENTRY, PROFILE, SCAN, ACCEPT, REJECT = 0x376EE0, 0x376F7D, 0x377060, 0x3770E8, 0x3772A0
CLEANUP, COOKIE, VERIFY_COOKIE, FREE = 0x377E2C, 0x215BEC0, 0x3BAB10, 0x281290
CALL_FORM, RESOLVE_CALL, RETURN_CALL = 0x376AA0, 0x376B35, 0x376EC0
ARENA = 0x5500000
CONTEXT, BC, OWNER_TABLE = ARENA, ARENA + 0x100, ARENA + 0x600
EMPTY_KEY, BUCKETS = 0xFFFFFFFFFFFFF000, 64
CODE = {"NOOP": 0xB04, "RET64": 0xE3C, "JCC_1": 0x797, "JMP_1": 0x7AB, "JMP64r": 0x7A7,
        "CALL64pcrel32": 0x454, "CALL64r": 0x455, "CALL64m": 0x452}
METHODS = ((VTABLE, 0xE0, 0x39A130), (VTABLE, 0xE8, 0x39A180),
           (ANALYSIS_VTABLE, 0x38, 0x2DB6B0), (ANALYSIS_VTABLE, 0x40, 0x2DB6D0))


class Option(NamedTuple):
    name: str
    name_site: int
    store: int
    value: int
    width: int


OPTIONS = {
    "min_execution_count": Option("false-dep-break-min-exec-count-threshold", 0x2127FB, 0x21283B, 0x22095B0, 4),
    "min_chain_reduction": Option("false-dep-break-min-chain-length-reduction threshold", 0x21291B, 0x21295B, 0x22093F0, 4),
    "max_iterations": Option("false-dep-break-max-iterations", 0x212B4B, 0x212B8B, 0x2209770, 4),
    "no_register_recovery": Option("false-dep-break-no-recover", 0x212C68, 0x212CA8, 0x2209850, 1),
}
RANGES = {
    "loop_profile_and_instruction_scan": (ENTRY, ACCEPT + 2),
    "reject_owned_block_path": (REJECT, 0x3772AD),
    "release_provisional_call_map": (CLEANUP, 0x377EDC),
    "check_direct_call_form": (CALL_FORM, RESOLVE_CALL + 3),
    "return_call_check": (0x376EBE, 0x376EDC),
    "initialize_empty_call_map": (0x36BA40, 0x36BA68),
    "check_pass_dispatch_call_site": (0x36A9B0, 0x36A9BD),
    "x86_call_classifier": (0x39A130, 0x39A175),
    "x86_return_classifier": (0x39A180, 0x39A18B),
    "descriptor_call_test": (0x2DB6B0, 0x2DB6CB),
    "descriptor_return_test": (0x2DB6D0, 0x2DB6EB),
    "check_tail_call_annotations": (0x30E470, 0x30E537),
    **{name + "_initializer": (option.name_site, option.store + (7 if option.width == 1 else 10))
       for name, option in OPTIONS.items()},
}


class Block(NamedTuple):
    count: int
    owned: bool
    rows: tuple[tuple[Instruction, bool], ...]


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, entry in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (base + entry,)
    for option_name, option in OPTIONS.items():
        name = instructions[option.name_site]
        inst = instructions[option.store]
        assert image.get_string_at_rva(rip_target(name, 1)).decode() == option.name
        assert rip_target(inst, 0) == option.value and inst.operands[1].imm == getattr(DEFAULT_OPTIONS, option_name)
    assert rip_target(instructions[0x376F69], 1) == OPTIONS["min_execution_count"].value
    for site, mnemonic, operands in (
        (0x36A9B8, "call", "0x376ee0"), (0x376F3A, "mov", "rax, qword ptr [rcx + 0x98]"),
        (0x376F52, "call", "0x376ee0"), (0x376F6F, "cmp", "qword ptr [r12 + 0x98], rax"),
        (0x37702C, "cmp", "rax, r12"), (0x377035, "cmp", "qword ptr [rdi + 0x98], -1"),
        (0x377089, "call", "0x30e470"), (0x3770A3, "call", "0x376aa0"),
        (0x3770C1, "call", "qword ptr [rax + 0xe8]"), (0x376ABF, "cmp", "qword ptr [rdx + 0x98], 0"),
        (0x376B1E, "cmp", "r9d, 1"), (0x376B2C, "cmp", "byte ptr [rax], 5"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, options={opt.name: getattr(DEFAULT_OPTIONS, key) for key, opt in OPTIONS.items()},
                synthetic_inputs=["supplied loop nesting, block ownership, backedge counts and child header counts", "decoded instructions and symbolic call outcomes",
                                  "graph construction boundary and standard runtime services"])


class FalseDependencyAdmissionProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        regions = tuple(self.machine.mem_regions())
        new_pages = {COOKIE & -0x1000, VERIFY_COOKIE & -0x1000, FREE & -0x1000,
                     *(option.value & -0x1000 for option in OPTIONS.values())}
        for page in new_pages:
            if not any(first <= page <= last for first, last, _ in regions):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        self.put(COOKIE, "Q", 0x7D50011)
        for address, callback in ((VERIFY_COOKIE, self.check_cookie), (FREE, self.release_null)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        for table, slot, entry in METHODS:
            self.put(table + slot, "Q", entry)
        for site, handler in ((ENTRY, self.note_entry), (PROFILE, self.note_profile), (SCAN, self.note_instruction),
                              (ACCEPT, self.graph_boundary), (REJECT, self.note_rejection),
                              (RESOLVE_CALL, self.resolve_call)):
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)
        self.put(CONTEXT, "2Q", BC, OWNER_TABLE)
        self.put(BC + 0x3E8, "Q", BUILDER)
        for name, option in OPTIONS.items():
            self.put(option.value, "I" if option.width == 4 else "B", 0x7F)
            self.machine.emu_start(option.store, 0, count=1)
            assert self.get(option.value, "I" if option.width == 4 else "B") == (getattr(DEFAULT_OPTIONS, name),)
        assert all(self.opcode_name(opcode) == name for name, opcode in CODE.items())

    def check_cookie(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.get(COOKIE, "Q")[0]

    def release_null(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == 0

    def note_entry(self, uc, address, size, data):
        self.entries.append(self.loop_ids[uc.reg_read(UC_X86_REG_RDX)])

    def note_profile(self, uc, address, size, data):
        self.profile.append(self.loop_ids[uc.reg_read(UC_X86_REG_R12)])

    def note_instruction(self, uc, address, size, data):
        self.checked.append(self.instructions[uc.reg_read(UC_X86_REG_RBX)][0])

    def graph_boundary(self, uc, address, size, data):
        self.outcomes.append((self.loop_ids[uc.reg_read(UC_X86_REG_R12)], True))
        uc.reg_write(UC_X86_REG_R14, 0)
        uc.reg_write(UC_X86_REG_RSI, 0)
        uc.reg_write(UC_X86_REG_RIP, CLEANUP)

    def note_rejection(self, uc, address, size, data):
        self.outcomes.append((self.loop_ids[uc.reg_read(UC_X86_REG_R12)], False))

    def resolve_call(self, uc, address, size, data):
        key, resolved = self.instructions[uc.reg_read(UC_X86_REG_R11)]
        self.calls.append(key)
        uc.reg_write(UC_X86_REG_RAX, int(resolved))
        uc.reg_write(UC_X86_REG_RIP, RETURN_CALL)

    def scan(self, tree, counts, loop_blocks, threshold):
        self.entries, self.profile, self.checked, self.outcomes, self.calls = [], [], [], [], []
        self.put(OPTIONS["min_execution_count"].value, "I", threshold)
        loop_ptrs = tuple(ARENA + 0x1000 + i * 0x180 for i in range(len(tree)))
        self.loop_ids = {pointer: i for i, pointer in enumerate(loop_ptrs)}
        owners = OWNER_TABLE + 0x20
        for bucket in range(BUCKETS):
            self.put(owners + 16 * bucket, "2Q", EMPTY_KEY, 0)
        assigned, block_index = 0, 0
        self.instructions = {}
        for label, (pointer, count, children, blocks) in enumerate(zip(loop_ptrs, counts, tree, loop_blocks, strict=True)):
            self.put(pointer + 0x98, "Q", count)
            self.put(pointer + 8, "2Q", pointer + 0xC0, pointer + 0xC0 + 8 * len(children))
            self.put(pointer + 0xC0, f"{len(children)}Q", *(loop_ptrs[child] for child in children))
            self.put(pointer + 0x20, "2Q", pointer + 0x100, pointer + 0x100 + 8 * len(blocks))
            for block_number, block in enumerate(blocks):
                address = ARENA + 0x2000 + 0x100 * block_index
                code = ARENA + 0x4000 + 0x100 * block_index
                operands = ARENA + 0x8000 + 0x200 * block_index
                block_index += 1
                self.put(pointer + 0x100 + 8 * block_number, "Q", address)
                self.put(address, "2Q", code, code + 32 * len(block.rows))
                self.put(address + 0x98, "Q", block.count)
                if block.owned:
                    slot = ((address ^ (address >> 5)) >> 4) & (BUCKETS - 1)
                    stride = 1
                    while self.get(owners + 16 * slot, "Q") != (EMPTY_KEY,):
                        slot = (slot + stride) & (BUCKETS - 1)
                        stride += 1
                    self.put(owners + 16 * slot, "2Q", address, pointer)
                    assigned += 1
                for index, (row, resolved) in enumerate(block.rows):
                    inst = code + index * 32
                    self.put_instruction(inst, operands + 64 * index, CODE[row.opcode], row.flags, row.location, row.operands)
                    self.instructions[inst] = (label, block_number, index), resolved
        self.put(OWNER_TABLE, "Q3I", owners, assigned, 0, BUCKETS)
        self.call(ENTRY, ((UC_X86_REG_RCX, CONTEXT), (UC_X86_REG_RDX, loop_ptrs[0])), count=85_000)
        return self.entries, self.profile, self.checked, self.calls, self.outcomes


def expected_scan(tree, counts, loop_blocks, threshold):
    entries, profile, checked, calls, outcomes = [], [], [], [], []
    options = replace(DEFAULT_OPTIONS, min_execution_count=threshold)

    def visit(label):
        entries.append(label)
        for child in tree[label]:
            visit(child)
        if not false_dependency_profile_eligible(counts[label], (loop_blocks[i][0].count for i in tree[label]), options):
            return
        profile.append(label)
        for block_number, block in enumerate(loop_blocks[label]):
            if not block.owned:
                continue
            if block.count == UNKNOWN_COUNT:
                outcomes.append((label, False))
                return
            for index, (row, resolved) in enumerate(block.rows):
                key = (label, block_number, index)
                checked.append(key)
                tail = any(kind == IMMEDIATE and value >> 56 in (4, 5) for kind, value in row.operands)
                if not tail and row.opcode.startswith("CALL"):
                    form, resolve = false_dependency_call_form(row, block.count)
                    if resolve:
                        calls.append(key)
                    if not form or resolve and not resolved:
                        outcomes.append((label, False))
                        return
                if tail or row.opcode == "RET64":
                    outcomes.append((label, False))
                    return
        outcomes.append((label, True))

    visit(0)
    return entries, profile, checked, calls, outcomes


def compare(image):
    probe = FalseDependencyAdmissionProbe(image)
    digest = hashlib.sha256()
    totals = dict(trees=0, loop_visits=0, passed_profile=0, admitted_to_graph=0, failed_code_scan=0,
                  native_instruction_checks=0, symbol_resolution_handoffs=0, child_profile_failures=0)
    symbol = (SYMBOL, 0x10000)
    nop = (Instruction("NOOP", 0, 0x10, ()), True)
    ret = (Instruction("RET64", 0, 0x20, ()), True)
    reg_call = (Instruction("CALL64r", 0, 0x40, ((REGISTER, 51),)), True)
    tail = (Instruction("JMP_1", 0, 0x50, (symbol, (MARKER, 0), (IMMEDIATE, 4 << 56))), True)
    direct = (Instruction("CALL64pcrel32", 0, 0x60, (symbol, (MARKER, 0), (IMMEDIATE, 11))), True)
    malformed = (Instruction("CALL64pcrel32", 0, 0x70, (symbol, (IMMEDIATE, 8))), True)
    indirect_jump = (Instruction("JMP64r", 0, 0x80, ((REGISTER, 51),)), True)
    patterns = ((nop,), (nop, ret), (nop, reg_call), (tail,), (nop, direct, nop), (nop, (direct[0], False)),
                (malformed,), (indirect_jump,))
    trees = (((),), ((1, 2), (), ()), ((1, 2), (3,), (), ()))
    minimum = DEFAULT_OPTIONS.min_execution_count
    for tree, threshold, backedges, child_count, pattern_index, owned in product(
        trees, (0, minimum, 0xFFFFFFFF), (0, minimum - 1, minimum, UNKNOWN_COUNT),
        (0, 1, UNKNOWN_COUNT), range(len(patterns)), (False, True),
    ):
        counts = tuple(backedges if label % 2 == 0 else minimum * 2 for label in range(len(tree)))
        loop_blocks = tuple(
            (Block(backedges if label == 0 else child_count if label == 1 else 1, owned, patterns[(pattern_index + label) % len(patterns)]),
             Block(1, True, (nop,))) for label in range(len(tree))
        )
        actual = probe.scan(tree, counts, loop_blocks, threshold)
        expected = expected_scan(tree, counts, loop_blocks, threshold)
        assert actual == expected, (tree, counts, loop_blocks, threshold, actual, expected)
        entries, profile, rows, calls, outcomes = actual
        digest.update(json.dumps(actual).encode())
        totals["trees"] += 1
        totals["loop_visits"] += len(entries)
        totals["passed_profile"] += len(profile)
        totals["admitted_to_graph"] += sum(success for _, success in outcomes)
        totals["failed_code_scan"] += sum(not success for _, success in outcomes)
        totals["native_instruction_checks"] += len(rows)
        totals["symbol_resolution_handoffs"] += len(calls)
        totals["child_profile_failures"] += sum(counts[i] >= threshold and i not in profile for i in entries)
    return dict(**totals, result_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
