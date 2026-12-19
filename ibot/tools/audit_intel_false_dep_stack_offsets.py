"""Replay Intel's stack displacement transfer and predecessor join."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RIP

from ibot.reference.false_dependencies import (
    STACK_CONFLICT, STACK_OPCODE_ADJUSTMENTS, STACK_UNREACHABLE, false_dependency_stack_adjustment, false_dependency_stack_join,
    false_dependency_stack_offset,
)
from ibot.reference.x86_shortening import Instruction
from .audit_intel_false_dep_admission import EMPTY_KEY, METHODS as CALL_METHODS, RANGES as CALL_RANGES
from .audit_intel_false_dep_callee_admission import CALLEE, CONTEXT, EXPRESSION, RECORDS, CalleeAdmissionProbe
from .audit_intel_icp_aggressive_index import NATIVE, REGISTER_DATA, SUPER_REGISTERS
from .audit_intel_icp_builders import REGISTER_DESCS
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_pic_classification import EVAL_MEMORY, RANGES as MEMORY_RANGES
from .audit_intel_mispredict_conditional_lowering import RANGES as WIDTH_RANGES
from .audit_intel_mispredict_simple_moves import RANGES as STACK_REGISTER_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, MC_INFO, VTABLE, map_ranges


TRANSFER, JOIN, JOIN_END = 0x36EB30, 0x36E686, 0x36E6EF
ARENA = 0x55C0000
TRACKER, STATE, REGION, BLOCK, FUNCTION, MRI, INPUT, OPERANDS, POSITION, FRAME, PREDECESSORS = (
    ARENA + offset for offset in (0, 0x100, 0x200, 0x300, 0x400, 0x500, 0x600, 0x640, 0x780, 0x920, 0xA00)
)
PUSH_TABLE, POP_TABLE = (0x39E31C, 0x39E351), (0x39E27C, 0x39E2BB)
RANGES = {
    "transfer_stack_offset": (TRANSFER, 0x36EDB0),
    "join_predecessor_offsets": (JOIN, JOIN_END),
    "evaluate_stack_arithmetic": (0x3A0D40, 0x3A0F9A),
    "x86_memory_operand": MEMORY_RANGES["decode_memory_operand"],
    **{name: WIDTH_RANGES[name] for name in ("x86_pop_width", "x86_push_width")},
    **{name: CALL_RANGES[name] for name in ("x86_call_classifier", "descriptor_call_test")},
    "stack_register": STACK_REGISTER_RANGES["stack_pointer_register"],
    "instruction_defines_register": NATIVE["register_definitions"],
    "check_superregister": NATIVE["super_register_query"],
}
METHODS = (
    CALL_METHODS[0], CALL_METHODS[2], (VTABLE, 0x400, RANGES["x86_push_width"][0]),
    (VTABLE, 0x3F0, RANGES["x86_pop_width"][0]), (VTABLE, 0x538, RANGES["stack_register"][0]),
    (VTABLE, 0x528, RANGES["evaluate_stack_arithmetic"][0]), (VTABLE, 0x4F0, EVAL_MEMORY),
)


class StackFixture(NamedTuple):
    opcode: str
    operands: tuple[tuple[int, int], ...] = ()
    returns: bool = False
    call: bool = False
    writes_rsp: bool = False


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, method in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == base + method
    for site, mnemonic, operands in (
        (0x36E68A, "mov", "ebx, 0x80000000"), (0x36E6C8, "mov", "ebx, 0x7fffffff"),
        (0x36E6DB, "cmp", "ebx, 0x80000000"), (0x36E6E3, "xor", "ebx, ebx"),
        (0x36EB72, "call", "qword ptr [rax + 0x400]"), (0x36EBAE, "call", "qword ptr [rax + 0x3f0]"),
        (0x36EC62, "call", "0x36b650"), (0x36EC81, "lea", "eax, [rsi - 8]"),
        (0x36ECAF, "lea", "eax, [rsi + 8]"), (0x36ED08, "call", "0x577da0"),
        (0x36ED89, "call", "qword ptr [rax + 0x528]"), (0x36ED9F, "cmove", "eax, ecx"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, methods=METHODS, width_table_sha256=[
        hashlib.sha256(read_rva(image, start, end - start)).hexdigest() for start, end in (PUSH_TABLE, POP_TABLE)
    ], synthetic_inputs=["decoded instruction and incoming stack offset", "admitted callee map and symbol associations",
                         "predecessor offsets and function entry marker"])


class StackOffsetProbe(CalleeAdmissionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (*REGISTER_DATA, PUSH_TABLE, POP_TABLE), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        for table, slot, target in METHODS:
            self.put(table + slot, "Q", target)
        self.put(TRACKER + 8, "Q", STATE)
        self.put(STATE, "Q", REGION)
        self.put(REGION + 0x20, "2Q", REGION + 0x80, REGION + 0x88)
        self.put(REGION + 0x80, "Q", BLOCK)
        self.put(BLOCK + 0x68, "Q", FUNCTION)
        self.put(FUNCTION + 0xA0, "Q", CONTEXT)
        self.put(CONTEXT + 0x3C8, "Q", MC_INFO)
        self.put(CONTEXT + 0x3F0, "Q", MRI)
        self.put(MRI, "Q", REGISTER_DESCS)
        self.put(MRI + 0x30, "Q", SUPER_REGISTERS)
        self.put(POSITION, "2Q", BLOCK, INPUT)

    def set_callee(self, resolution):
        self.seed_symbols(resolution != "unresolved", resolution == "secondary", resolution == "variant")
        admitted = resolution in ("admitted", "secondary", "variant", "unresolved")
        for index in range(8):
            self.put(RECORDS + 72 * index, "Q", EMPTY_KEY)
        if admitted:
            index = ((CALLEE ^ (CALLEE >> 5)) >> 4) & 7
            self.put(RECORDS + 72 * index, "Q", CALLEE)
        self.put(STATE + 0x38, "Q3I", RECORDS, int(admitted), 0, 8)

    def transfer(self, row, incoming):
        self.locked, self.lookups = False, 0
        self.put_instruction(INPUT, OPERANDS, self.opcodes[row.opcode], row.flags, row.location, row.operands)
        result = self.call(TRANSFER, ((UC_X86_REG_RCX, TRACKER), (UC_X86_REG_RDX, incoming & 0xFFFFFFFF),
                                      (UC_X86_REG_R8, POSITION)), count=40_000)
        assert not self.locked and self.instruction(INPUT) == row
        return signed32(result), self.lookups

    def join(self, offsets, entry):
        for index, value in enumerate(offsets):
            self.put(PREDECESSORS + 24 * index, "i", value)
        self.put(FRAME - 0x50, "QI", PREDECESSORS, len(offsets))
        self.machine.reg_write(UC_X86_REG_RBP, FRAME)
        self.machine.reg_write(UC_X86_REG_R9, int(entry))
        self.machine.emu_start(JOIN, JOIN_END, count=128)
        assert self.machine.reg_read(UC_X86_REG_RIP) == JOIN_END
        return signed32(self.machine.reg_read(UC_X86_REG_RBX))


def signed32(value):
    return (value & 0x7FFFFFFF) - (value & 0x80000000)


def compare(image):
    probe = StackOffsetProbe(image)
    names, _, _ = decode_aliases(image)
    totals = dict(width_opcodes=0, push_opcodes=0, pop_opcodes=0, transfer_cases=0, join_cases=0,
                  call_transfers=0, conflicts=0, known_adjustments=0)
    digest = hashlib.sha256()

    for name, opcode in probe.opcodes.items():
        probe.put(INPUT, "I", opcode)
        arguments = ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, INPUT))
        push = probe.call(RANGES["x86_push_width"][0], arguments)
        pop = probe.call(RANGES["x86_pop_width"][0], arguments)
        delta = STACK_OPCODE_ADJUSTMENTS.get(name, 0)
        assert (push, pop) == (max(-delta, 0), max(delta, 0)), (name, push, pop)
        totals["width_opcodes"] += 1
        totals["push_opcodes"] += bool(push)
        totals["pop_opcodes"] += bool(pop)
        digest.update(json.dumps((name, push, pop)).encode())

    def reg(name):
        return REGISTER, names.index(name)

    rsp, esp, rax, rbp = map(reg, ("RSP", "ESP", "RAX", "RBP"))
    imm, none = (IMMEDIATE, -48), (REGISTER, 0)
    inputs = (
        StackFixture("NOOP"), StackFixture("PUSH64r", (rax,)),
        StackFixture("PUSH16i8", ((IMMEDIATE, 11),)), StackFixture("POP64r", (rax,)),
        StackFixture("POP64r", (rsp,)), StackFixture("POPF64"),
        StackFixture("RET64", returns=True), StackFixture("RETI64", ((IMMEDIATE, 24),), returns=True),
        StackFixture("CALL64pcrel32", ((SYMBOL, EXPRESSION),), call=True), StackFixture("CALL64r", (rax,), call=True),
        StackFixture("ADD64ri32", (rsp, rsp, imm), writes_rsp=True),
        StackFixture("ADD64ri8", (rsp, rsp, (IMMEDIATE, 64)), writes_rsp=True),
        StackFixture("ADD64i32", ((IMMEDIATE, 12),)),
        StackFixture("SUB64ri8", (rsp, rsp, (IMMEDIATE, 72)), writes_rsp=True),
        StackFixture("SUB64ri32", (rsp, rsp, imm), writes_rsp=True),
        StackFixture("AND64ri8", (rsp, rsp, (IMMEDIATE, -16)), writes_rsp=True),
        StackFixture("MOV64rr", (rsp, rbp), writes_rsp=True), StackFixture("MOV64rr", (rsp, rsp), writes_rsp=True),
        StackFixture("MOV32rr", (esp, reg("EAX")), writes_rsp=True), StackFixture("LEAVE64", writes_rsp=True),
        *(StackFixture("LEA64r", (rsp, base, (IMMEDIATE, scale), index, disp, seg), writes_rsp=True)
          for base, scale, index, disp, seg in (
              (rsp, 1, none, imm, none), (rsp, 2, none, imm, none), (rbp, 1, none, imm, none),
              (rsp, 2, rax, imm, none), (rsp, 1, none, (SYMBOL, EXPRESSION), none),
              (rsp, 1, none, imm, reg("FS")), (none, 1, none, imm, none),
          )),
    )
    offsets = (STACK_UNREACHABLE, STACK_UNREACHABLE + 1, -128, -24, 0, 40, STACK_CONFLICT - 1, STACK_CONFLICT)
    for resolution in ("admitted", "absent", "secondary", "variant", "unresolved"):
        probe.set_callee(resolution)
        for case, incoming, annotated in product(inputs, offsets, (False, True)):
            operands = case.operands + (((MARKER, 0), (IMMEDIATE, 0xA012)) if annotated else ())
            row = Instruction(case.opcode, 0, ARENA + 0x1000, operands)
            plain = case.opcode == "CALL64pcrel32"
            admitted = plain and resolution in ("admitted", "secondary") if case.call else None
            adjustment = false_dependency_stack_adjustment(row, rsp[1], admitted_callee=admitted,
                                                           returns=case.returns, writes_rsp=case.writes_rsp)
            expected = false_dependency_stack_offset(incoming, adjustment)
            actual, lookups = probe.transfer(row, incoming)
            assert actual == expected, (row, incoming, resolution, actual, expected, adjustment)
            assert lookups == (case.call and incoming not in (STACK_UNREACHABLE, STACK_CONFLICT))
            totals["transfer_cases"] += 1
            totals["call_transfers"] += case.call
            totals["conflicts"] += actual == STACK_CONFLICT
            totals["known_adjustments"] += incoming != actual and actual not in (STACK_UNREACHABLE, STACK_CONFLICT)
            digest.update(json.dumps((row, resolution, incoming, actual, lookups)).encode())
    for length in range(4):
        for offsets, entry in product(product((STACK_UNREACHABLE, STACK_CONFLICT, -8, 0, 32), repeat=length), (False, True)):
            expected = false_dependency_stack_join(offsets, entry=entry)
            actual = probe.join(offsets, entry)
            assert actual == expected, (offsets, entry, actual, expected)
            totals["join_cases"] += 1
            digest.update(json.dumps((offsets, entry, actual)).encode())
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
