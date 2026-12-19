"""Replay Intel's non-temporal loop admission, instruction copying, and opcode selection."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R13, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import InlineCloneProbe, Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_relocation_serialization import vtable_class
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, DESCRIPTORS, INST, OPCODE_COUNT, RETURN, VTABLE, map_ranges


LOOP, CREATE_CLONE, AFTER_REWRITE = 0x3372B0, 0x337A90, 0x33751E
THRESHOLD_RVA, DEFAULT_THRESHOLD = 0x215B880, 100_000
BRANCH, MOVE, CONVERT, COMPARE, ADD_SUB = 0x39B9C0, 0x39D0D0, 0x39D0F0, 0x39BD30, 0x39BD60
METHODS = ((0x18, BRANCH), (0x140, MOVE), (0x148, CONVERT), (0x160, COMPARE), (0x168, ADD_SUB))
TABLES = {
    "compare_opcodes": (0x309CDC, 0x309CD6, 0x4E6, 36),
    "test_opcodes": (0x30A24C, 0x30A246, 0x130B, 20),
    "add_opcodes": (0x308E90, 0x308E89, 0x203, 156),
    "subtract_opcodes": (0x307980, 0x307979, 0x1216, 156),
}
CONVERSIONS = {"MOVDQUmr": "MOVNTDQmr", "VMOVDQUYmr": "VMOVNTDQYmr", "VMOVDQUmr": "VMOVNTDQmr"}
MOVE_RANGE = range(0x2E8A, 0x2E92)
RANGES = {
    "dispatch_ntstore_pass": (0x17644E, 0x1764BA),
    "initialize_ntstore_count_option": (0x20FFB6, 0x210039),
    "run_ntstore_pass": (0x3378B0, 0x337A8A),
    "visit_function_loops": (0x337EA0, 0x337FBD),
    "visit_nested_loops": (0x337DC0, 0x337E77),
    "test_clone_and_rewrite_loop": (LOOP, 0x3378A6),
    "count_vex_move": (MOVE, 0x39D0E5),
    "select_non_temporal_opcode": (CONVERT, 0x39D11C),
    "vex_move_predicate": (0x30A590, 0x30A5B4),
    "skip_compare_or_test": (COMPARE, 0x39BD5D),
    "skip_add_or_subtract": (ADD_SUB, 0x39BD8D),
    "compare_predicate": (0x309CB0, 0x309CDC),
    "test_predicate": (0x30A220, 0x30A24C),
    "add_predicate": (0x308E60, 0x308E8F),
    "subtract_predicate": (0x307950, 0x30797F),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert vtable_class(image, 0x1EC7A88) == ".?AVAngelFireNtStoreOptimizer@bolt@llvm@@"
    for slot, target in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    name = image.get_string_at_rva(rip_target(instructions[0x20FFB6], 1)).decode("ascii")
    assert name == "ntstore-ec-threshold"
    assert rip_target(instructions[0x210007], 0) == rip_target(instructions[0x337303], 1) == THRESHOLD_RVA
    assert instructions[0x210007].operands[1].imm == DEFAULT_THRESHOLD
    for address, mnemonic, operands in (
        (0x176455, "cmp", "dword ptr [rcx + 0x30], 0"), (0x1764B5, "call", "0x3378b0"),
        (0x3372F6, "cmp", "r8, 1"), (0x337310, "jb", "0x337889"),
        (0x3373AB, "jbe", "0x337889"), (0x3373F5, "call", "0x337a90"),
        (0x337460, "call", "0x2c5d20"), (0x3374AE, "call", "0x2af3f0"),
        (0x3374F0, "call", "qword ptr [rax + 0x140]"), (0x337507, "call", "qword ptr [rax + 0x148]"),
        (0x337511, "mov", "r13d, dword ptr [rax + 8]"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(address), row.mnemonic, row.op_str)
    data = {}
    for role, (rva, target, first, count) in TABLES.items():
        table = read_rva(image, rva, 4 + count)
        assert table == struct.pack("<I", target) + bytes(count)
        data[role] = dict(rva=rva, first_opcode=first, count=count, sha256=hashlib.sha256(table).hexdigest())
    move_table = read_rva(image, 0x30A5B4, 4 * len(MOVE_RANGE))
    assert move_table == struct.pack("<I", 0x30A5AE) * len(MOVE_RANGE)
    return dict(ranges=ranges, methods=METHODS, opcode_selector_tables=data,
                move_table_sha256=hashlib.sha256(move_table).hexdigest(), option=dict(name=name, default=DEFAULT_THRESHOLD),
                fixtures=["decoded loop block vectors and profile counts", "allocation and the initial empty clone block"])


class NtStoreProbe(InlineCloneProbe):
    def __init__(self, image):
        super().__init__(image)
        native = tuple(span for name, span in RANGES.items() if name not in (
            "dispatch_ntstore_pass", "initialize_ntstore_count_option", "run_ntstore_pass", "visit_function_loops", "visit_nested_loops",
        ))
        tables = tuple((rva, rva + 4 + count) for rva, _, _, count in TABLES.values())
        map_ranges(self.machine, image, (*native, *tables, (0x30A5B4, 0x30A5D4), (CREATE_CLONE, CREATE_CLONE + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(THRESHOLD_RVA & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for slot, target in METHODS:
            self.put(VTABLE + slot, "Q", target)
        self.machine.mem_write(CREATE_CLONE, b"\xc3")
        self.clone_provider = self.machine.hook_add(UC_HOOK_CODE, self.provide_clone, begin=CREATE_CLONE, end=CREATE_CLONE)
        self.machine.hook_add(UC_HOOK_CODE, self.stop_at_end, begin=AFTER_REWRITE, end=AFTER_REWRITE)
        self.registers, _, _ = decode_aliases(image)

    def provide_clone(self, uc, address, size, data):
        context, owner = self.get(uc.reg_read(UC_X86_REG_RCX), "2Q")
        assert context == self.context and self.get(owner, "Q") == (self.function,)
        assert uc.reg_read(UC_X86_REG_RDX) == self.source
        assert self.get(self.clone_block, "2Q")[0] == self.get(self.clone_block, "2Q")[1]
        uc.reg_write(UC_X86_REG_RAX, self.clone_block)

    def compare_catalogue(self):
        memberships = Counter()
        digest = hashlib.sha256()
        accepted_moves = []
        for opcode in range(OPCODE_COUNT):
            self.put(INST, "IIQQII", opcode, 0, 0, INST + 32, 0, 0)
            registers = ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, INST))
            name = self.opcode_name(opcode)
            flags, = self.get(DESCRIPTORS - 32 * opcode + 0x10, "I")
            compare, test, add, subtract = (first <= opcode < first + count for _, _, first, count in TABLES.values())
            expected = (bool(flags & 0x400), opcode in MOVE_RANGE, compare or test, add or subtract)
            actual = tuple(bool(self.call(method, registers) & 0xFF) for method in (BRANCH, MOVE, COMPARE, ADD_SUB))
            assert actual == expected, (opcode, name, actual, expected)
            self.call(CONVERT, registers)
            target, = self.get(INST, "I")
            assert self.opcode_name(target) == CONVERSIONS.get(name, name)
            memberships.update(branch=actual[0], vex_move=actual[1], compare_or_test=actual[2], add_or_subtract=actual[3],
                               opcode_changes=opcode != target)
            if actual[1]:
                accepted_moves.append(name)
            digest.update(struct.pack("<I4?", target, *actual))
        return dict(opcodes=OPCODE_COUNT, **memberships, vex_move_names=accepted_moves, sha256=digest.hexdigest())

    def replay_loop(self, code, count, threshold, block_count, spare):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.context, self.function, self.source, self.clone_block, loop, owned, state = (
            self.reserve(length) for length in (0x460, 0x500, 0xD0, 0xD0, 0x48, 0x10, 0x30)
        )
        self.put(self.context + 0x3E8, "Q", BUILDER)
        self.put(self.function + 0xA0, "Q", self.context)
        for block in (self.source, self.clone_block):
            self.put(block + 0x68, "Q", self.function)
        self.put(self.source + 0x98, "Q", count)
        self.put(self.source + 0xA8, "I", sum(row.opcode == "CFI_INSTRUCTION" for row in code))
        self.put(loop + 0x20, "3Q", owned, owned + block_count * 8, owned + 16)
        self.put(owned, "2Q", self.source, self.reserve(0xD0))
        self.write_block_code(self.source, code, 0)
        self.write_block_code(self.clone_block, (), spare)
        initial = self.allocations.copy()
        self.put(THRESHOLD_RVA, "I", threshold)
        self.put(self.stack_pointer, "Q", RETURN)
        for reg, value in ((UC_X86_REG_RSP, self.stack_pointer), (UC_X86_REG_RCX, state), (UC_X86_REG_RDX, loop),
                           (UC_X86_REG_R8, self.context)):
            self.machine.reg_write(reg, value)
        self.stop = AFTER_REWRITE
        self.machine.emu_start(LOOP, RETURN, count=100_000)
        end = self.machine.reg_read(UC_X86_REG_RIP)
        assert end in (RETURN, AFTER_REWRITE)
        assert self.get(state + 0x10, "I") == (0,)
        original = self.read_block_code(self.source)
        cloned = self.read_block_code(self.clone_block)
        if end == RETURN:
            assert self.machine.reg_read(UC_X86_REG_RAX) & 0xFF == 0 and self.allocations == initial
            assert self.get(self.clone_block + 0x98, "Q") == (0,)
            return False, original, cloned, None
        assert self.get(self.clone_block + 0x98, "Q") == (count,)
        return True, original, cloned, self.machine.reg_read(UC_X86_REG_R13) & 0xFFFFFFFF


def control_rows(registers):
    rax, rcx, v128, v256 = (registers.index(name) for name in ("RAX", "RCX", "XMM0", "YMM1"))
    memory = ((REGISTER, rax), (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, 0), (REGISTER, 0))
    alternate = ((REGISTER, rcx), *memory[1:3], (IMMEDIATE, -16), memory[4])
    vstore = Row("VMOVDQUmr", 0x4000, (*memory, (REGISTER, v128)))
    wstore = Row("VMOVDQUYmr", 0x4010, (*alternate, (REGISTER, v256)))
    vload = Row("VMOVDQUYrm", 0x4020, ((REGISTER, v256), *memory))
    vcopy = Row("VMOVDQUrr_REV", 0x4025, ((REGISTER, v128), (REGISTER, v128)))
    sse = vstore._replace(opcode="MOVDQUmr")
    cmp = Row("CMP64rm", 0x4030, ((REGISTER, rcx), *memory), 2)
    test = Row("TEST64ri32", 0x4040, ((REGISTER, rcx), (IMMEDIATE, 16)))
    add = Row("ADD64mr", 0x4050, (*memory, (REGISTER, rcx)))
    sub = Row("SUB64ri8", 0x4060, ((REGISTER, rcx), (REGISTER, rcx), (IMMEDIATE, 1)))
    branch = Row("JCC_1", 0x4070, ((SYMBOL, 0x40000), (IMMEDIATE, 5)))
    tail = Row("JMP_4", 0x4075, ((SYMBOL, 0x40000), (MARKER, 0), (IMMEDIATE, 4 << 56)))
    nop = Row("NOOP", 0x4080)
    return (
        ((), False), ((vstore,), False), ((vstore, wstore), True), ((wstore, vstore), True),
        ((vload, vcopy), True), ((wstore, vload), True), ((vload, wstore), True),
        ((wstore, sse, vstore), False), ((vstore, nop, wstore), False), ((vstore, tail, wstore), False),
        ((vstore, cmp, test, add, sub, wstore, branch), True), ((cmp, test, add, sub, branch), False),
    )


def compare(image):
    probe = NtStoreProbe(image)
    catalogue = probe.compare_catalogue()
    totals, examples = Counter(), []
    profiles = ((0, 0), (1, 0), (DEFAULT_THRESHOLD, DEFAULT_THRESHOLD - 1), (DEFAULT_THRESHOLD, DEFAULT_THRESHOLD),
                (DEFAULT_THRESHOLD, DEFAULT_THRESHOLD + 1), (DEFAULT_THRESHOLD, UNKNOWN_COUNT), (0xFFFFFFFF, 0xFFFFFFFF))
    move_names = set(catalogue["vex_move_names"])
    for (code, qualified), (threshold, count), blocks, spare in product(control_rows(probe.registers), profiles, (1, 2), (0, 10)):
        accepted, original, clone, selected = probe.replay_loop(code, count, threshold, blocks, spare)
        expected = qualified and blocks == 1 and count >= threshold
        assert accepted == expected, (code, count, threshold, blocks, accepted)
        expected_original = tuple(row._replace(opcode=CONVERSIONS.get(row.opcode, row.opcode)) for row in code) if expected else code
        assert original == expected_original and clone == (code if expected else ())
        expected_register = next(row.operands[0][1] for row in reversed(code) if row.opcode in move_names) if expected else None
        assert selected == expected_register
        rewrites = sum(a.opcode != b.opcode for a, b in zip(code, original, strict=True))
        totals.update(cases=1, admitted=accepted, cloned_instructions=len(clone), non_temporal_rewrites=rewrites,
                      admitted_without_rewriting=accepted and not rewrites)
        if expected and threshold == count == DEFAULT_THRESHOLD and not spare:
            examples.append(dict(input=[row.opcode for row in code], translated=[row.opcode for row in original],
                                 fallback=[row.opcode for row in clone], selected_register=probe.registers[selected]))
    return dict(opcode_catalogue=catalogue, comparison=dict(totals), examples=examples)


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
