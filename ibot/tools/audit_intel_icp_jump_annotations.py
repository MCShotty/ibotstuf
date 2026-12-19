"""Replay Intel's instruction edits and annotations after registering a jump table."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R12,
)

from .audit_intel_icp_aggressive_index import EAX, LEA64r, MOVSX64rm32, NAME_IDS, RAX, RCX, RDX
from .audit_intel_icp_builders import EXPRESSION_HELPER, VTABLE
from .audit_intel_icp_immediate_guards import CONSTANT_EXPRESSION
from .audit_intel_icp_index_vector import (
    CONTEXT, EXPRESSIONS, FETCH_LOAD, IMMEDIATE, INPUT, LOCATION, MARKER, OPERANDS, REGISTER, SOURCE,
    SOURCE_COPY, SYMBOL,
)
from .audit_intel_icp_jump_registry import (
    DATA_SYMBOL, DRIVER_FRAME, DRIVER_SP, FINISHED, LOOKUP, OLD_LABEL, REGISTERED, JumpRegistryProbe,
)
from .audit_intel_icp_jump_targets import HELPERS, METHODS
from .audit_intel_icp_jump_validation import ASM, BC, ENTRY_SP, FUNCTION, TABLE, encode
from .audit_intel_icp_pic_classification import JMP64r, MOV32rm, RIP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, MASK64, map_ranges


SET_INDEX = 0x30E900
JMP64m, CALL64r = 0x7A4, 0x455
BASE_SYMBOL, OWNER_SENTINEL, OWNER_BUCKETS = INPUT + 0xE00, INPUT + 0xE40, INPUT + 0xE80
ALLOCATOR = OWNER_SENTINEL + 0x18
TAGS = {
    **NAME_IDS,
    b"Mov32PICJumpTable": 0x75,
    b"Mov32PICJumpTableMov": 0x76,
    b"JumpTableAddress": 0x77,
    b"JTIndexReg": 0x78,
}
BUILDER_METHODS = {
    **METHODS,
    "decode_symbol_parts": (0x5F0, 0x39A240),
    "widen_indexed_load": (0x9C0, 0x3B22C0),
    "is_indirect_branch": (0x40, 0x39A0E0),
}
RANGES = {
    "after_table_registration": (REGISTERED, FINISHED),
    "local_table_entry": (0x291360, 0x291443),
    "replace_memory_displacement": (0x290CF0, 0x290D7E),
    **HELPERS,
    "decode_symbol_parts": (0x39A240, 0x39A2C2),
    "widen_indexed_load": (0x3B22C0, 0x3B22CF),
    "is_indirect_branch": (0x39A0E0, 0x39A0EB),
    "instruction_descriptor_is_indirect_branch": (0x2DB690, 0x2DB6AB),
    "write_branch_index": (SET_INDEX, 0x30E98F),
    "add_annotation_operand": (0x172C00, 0x172F30),
    "bool_annotation": (0x2AA530, 0x2AA686),
    "uint64_annotation": (0x2AA690, 0x2AA779),
    "uint16_annotation": (0x311350, 0x3114F6),
    "has_annotation": (0x310A10, 0x310A6D),
    "read_annotation": (0x2AD620, 0x2AD6A1),
    "binary_expression": (0x2BC170, 0x2BC24E),
    "constant_expression": CONSTANT_EXPRESSION,
}
NEW_PAGES = (
    "replace_memory_displacement", "add_annotation_operand", "bool_annotation", "uint64_annotation",
    "uint16_annotation", "has_annotation", "read_annotation", "binary_expression",
)
CALLBACKS = {"intern_name": 0x16D9A0, "get_allocator": 0x172950, "allocate_owner": 0x281FF0}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, name in (
        (0x2982F2, b"Mov32PICJumpTable"), (0x298325, b"Mov32PICJumpTableMov"),
        (0x298397, b"JumpTableAddress"), (0x30E93F, b"JTIndexReg"),
    ):
        assert image.get_string_at_rva(rip_target(instructions[site], 1)) == name
    for site, mnemonic, operands in (
        (0x2981E8, "mov", "qword ptr [rsi + 0x58], rdi"),
        (0x2981EC, "mov", "dword ptr [rsi + 0x60], r12d"),
        (0x29821A, "mov", "qword ptr [rsi + 0x68], rcx"),
        (0x298293, "mov", "ecx, 0x12"),
        (0x29835B, "call", "qword ptr [rax + 0x9c0]"),
        (0x2983A7, "add", "rdi, qword ptr [rsp + 0x70]"),
        (0x2983F0, "call", "0x30e900"), (0x298435, "call", "0x2813c0"),
        (0x30E92E, "mov", "r8d, 3"), (0x30E975, "mov", "word ptr [rax], si"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    methods = [(VTABLE, slot, body) for slot, body in BUILDER_METHODS.values()]
    methods.append((ANALYSIS_VTABLE, 0x30, 0x2DB690))
    for vtable, slot, body in methods:
        assert struct.unpack("<Q", read_rva(image, vtable + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + body
    return dict(ranges=ranges, methods=methods, synthetic_callbacks=CALLBACKS)


class JumpAnnotationProbe(JumpRegistryProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES[role] for role in NEW_PAGES), UC_PROT_READ | UC_PROT_EXEC)
        for role in RANGES.keys() - set(NEW_PAGES):
            start, end = RANGES[role]
            self.machine.mem_write(start, read_rva(image, start, end - start))
        map_ranges(self.machine, image, ((0x16D9A0, 0x16D9A1),), UC_PROT_READ | UC_PROT_EXEC)
        for role, address in CALLBACKS.items():
            self.machine.mem_write(address, b"\xc3")
            self.service_hooks[address] = self.machine.hook_add(
                UC_HOOK_CODE, getattr(self, role), begin=address, end=address,
            )
        for slot, body in BUILDER_METHODS.values():
            self.put(VTABLE + slot, "Q", body)
        self.put(ANALYSIS_VTABLE + 0x30, "Q", 0x2DB690)
        self.put(BUILDER + 0x10, "Q", OWNER_SENTINEL)
        self.put(BUILDER + 0x20, "Q", OWNER_BUCKETS)
        self.put(BUILDER + 0x38, "Q", 0)
        self.put(OWNER_BUCKETS, "QQ", OWNER_SENTINEL, OWNER_SENTINEL)
        for opcode, name in (
            (JMP64m, "JMP64m"), (JMP64r, "JMP64r"), (LEA64r, "LEA64r"), (CALL64r, "CALL64r"),
            (MOV32rm, "MOV32rm"), (MOVSX64rm32, "MOVSX64rm32"),
        ):
            assert self.opcode_name(opcode) == name

    def end_driver(self, uc, address, size, data):
        if address != REGISTERED:
            uc.emu_stop()

    def intern_name(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER
        pointer, length = self.get(uc.reg_read(UC_X86_REG_RDX), "QQ")
        name = self.image.get_string_at_rva(pointer)
        assert len(name) == length
        uc.reg_write(UC_X86_REG_RAX, TAGS[name])

    def get_allocator(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER and uc.reg_read(UC_X86_REG_RDX) == 0
        uc.reg_write(UC_X86_REG_RAX, ALLOCATOR)

    def allocate_owner(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == ALLOCATOR
        assert (uc.reg_read(UC_X86_REG_RDX), uc.reg_read(UC_X86_REG_R8)) == (16, 8)
        uc.reg_write(UC_X86_REG_RAX, self.reserve(16))

    def prepare_instruction(self, address, slots, opcode, operands):
        self.put_instruction(address, slots, opcode, 0, LOCATION, operands)
        self.put(address + 0x1C, "I", 12)

    def symbol(self, operand):
        kind, pointer = operand
        assert kind == SYMBOL
        kind, location, symbol = self.get(pointer, "B7xQQ")
        assert (kind, location) == (2, 0)
        return symbol

    def annotation(self, operand, name, form):
        kind, value = operand
        assert kind == IMMEDIATE and value >> 56 == TAGS[name]
        owner = value & 0x00FFFFFFFFFFFFFF
        assert self.allocations[owner] == 16
        return self.get(owner + 8, form)[0]

    def build_base(self, bias, addend):
        self.machine.mem_write(EXPRESSIONS, bytes(0x800))
        self.put(CONTEXT + 0xB8, "Q", ASM)
        self.put(CONTEXT + 0xE8, "QQ", EXPRESSIONS, EXPRESSIONS + 0x800)
        self.put(BC + 0x360, "Q", CONTEXT)
        base = self.invoke(EXPRESSION_HELPER, BASE_SYMBOL, 0, CONTEXT)
        if addend:
            constant = self.invoke(CONSTANT_EXPRESSION[0], addend & MASK64, CONTEXT)
            self.put(ENTRY_SP + 0x28, "Q", 0)
            base = self.invoke(RANGES["binary_expression"][0], 0, base, constant, CONTEXT)
        self.put(DRIVER_FRAME - 0x10, "Q", base)
        self.put(DRIVER_FRAME - 0x60, "Q", bias & MASK64)
        return base

    def table_edits(self, opcode, bias, addend, existing, full, *, index=RDX):
        pic = opcode != JMP64m
        raw = b"".join(struct.pack("<i" if pic else "<Q", value)
                       for value in encode((FUNCTION + 8, FUNCTION + 16), pic, bias))
        self.setup(raw, data_name=b"switch_table")
        if existing:
            self.seed_table(kind=int(pic), width=4 if pic else 8, raw_count=2, symbol_count=0)
        table_label = OLD_LABEL if existing else DATA_SYMBOL
        self.put(BC + 0x3E8, "Q", BUILDER)
        base = self.build_base(bias, addend)
        base_instruction = SOURCE_COPY if pic else SOURCE
        indexed_load = FETCH_LOAD if pic else 0
        width = 4 if pic else 8
        memory = ((REGISTER, RCX if pic else RAX), (IMMEDIATE, width), (REGISTER, index),
                  (SYMBOL, base), (REGISTER, 0))
        lea = ((REGISTER, RCX), (REGISTER, RIP), (IMMEDIATE, 1), (REGISTER, 0), (SYMBOL, base), (REGISTER, 0))
        load = ((REGISTER, EAX if opcode == MOV32rm else RAX), *memory[:3],
                (IMMEDIATE, bias), (REGISTER, 0))
        if pic:
            self.prepare_instruction(SOURCE, OPERANDS, JMP64r, ((REGISTER, RAX),))
            self.prepare_instruction(base_instruction, OPERANDS + 0x200, LEA64r, lea)
            self.prepare_instruction(indexed_load, OPERANDS + 0x100, opcode, load)
        else:
            self.prepare_instruction(SOURCE, OPERANDS, JMP64m, memory)
        self.put(DRIVER_FRAME - 0x78, "H", index)
        self.put(DRIVER_FRAME - 0x70, "Q", base_instruction)
        self.put(DRIVER_FRAME + 0xC8, "Q", SOURCE)
        self.put(DRIVER_FRAME + 0xD8, "Q", LOCATION)
        self.put(DRIVER_SP + 0x78, "Q", indexed_load)
        vector = self.owner + 0x3B8
        inline = vector + 0x10
        self.put(vector, "QIIQQ", inline, int(full), 1, LOCATION - 8, TABLE + 16)
        self.machine.reg_write(UC_X86_REG_RBX, 0)
        self.machine.reg_write(UC_X86_REG_R12, RCX if pic else 0)
        stop, result = self.dispatch(pic=pic, bias=bias)
        assert (stop, result & 0xFF) == (FINISHED, 3 if pic else 2)
        table = self.invoke(LOOKUP, BC, TABLE)
        assert table and self.get(table + 0x58, "qIB") == (bias, RCX if pic else 0, 0)
        assert self.get(table + 0x68, "Q") == (BASE_SYMBOL if bias else 0,)
        pairs, size, capacity = self.get(vector, "QII")
        assert (size, capacity, pairs == inline) == (1 + int(full), 3 if full else 1, not full)
        assert self.get(pairs + 16 * (size - 1), "QQ") == (LOCATION, TABLE)
        if full:
            assert self.get(pairs, "QQ") == (LOCATION - 8, TABLE + 16)

        transfer_opcode, flags, location, transfer = self.instruction(SOURCE)
        assert (transfer_opcode, flags, location) == ("JMP64r" if pic else "JMP64m", 0, LOCATION)
        if pic:
            assert transfer[:1] == ((REGISTER, RAX),)
        operand_count = 1 if pic else 5
        assert transfer[operand_count] == (MARKER, 0)
        assert transfer[-2] == (IMMEDIATE, (3 << 56) | TABLE)
        assert self.annotation(transfer[-1], b"JTIndexReg", "H") == index
        operated = self.instruction(base_instruction)[3]
        original_count = len(lea if pic else memory)
        assert operated[original_count] == (MARKER, 0)
        tags = operated[original_count + 1:]
        assert self.annotation(tags[-1] if pic else tags[0], b"JumpTableAddress", "Q") == TABLE + bias
        if pic and bias:
            assert operated[:original_count] == lea
            assert len(tags) == 2 and self.annotation(tags[0], b"Mov32PICJumpTable", "B") == 1
            after_opcode, flags, location, after_load = self.instruction(indexed_load)
            assert (after_opcode, flags, location) == ("MOVSX64rm32", 0, LOCATION)
            assert after_load[:4] == load[:4]
            kind, expr = after_load[4]
            assert kind == SYMBOL
            expr_type, operation, location, left, right = self.get(expr, "B3xIQQQ")
            assert (expr_type, operation & 0xFFFFFF, location, right) == (0, 0x12, 0, base)
            assert self.symbol((SYMBOL, left)) == table_label
            assert after_load[5:7] == (load[5], (MARKER, 0))
            assert len(after_load) == 8 and self.annotation(after_load[7], b"Mov32PICJumpTableMov", "B") == 1
        else:
            slot = original_count - 2
            assert len(tags) == (1 if pic else 3)
            before = lea if pic else memory
            assert operated[:slot] == before[:slot] and operated[slot + 1] == before[slot + 1]
            assert self.symbol(operated[slot]) == table_label
            if pic:
                assert self.instruction(indexed_load) == (self.opcode_name(opcode), 0, LOCATION, load)

    def set_index(self, opcode, index, known):
        self.setup()
        operands = ((REGISTER, RAX),)
        self.prepare_instruction(SOURCE, OPERANDS, opcode, operands)
        self.put(ENTRY_SP + 0x28, "H", 0)
        success = self.invoke(SET_INDEX, BUILDER, SOURCE, TABLE, index) & 0xFF
        assert success == known
        observed = self.instruction(SOURCE)[3]
        if known:
            assert observed[:3] == (*operands, (MARKER, 0), (IMMEDIATE, (3 << 56) | TABLE))
            assert len(observed) == 4 and self.annotation(observed[3], b"JTIndexReg", "H") == index
        else:
            assert observed == operands and not self.allocations


def compare(probe):
    counts = dict(absolute=0, pic_zero_displacement=0, pic_nonzero_displacement=0, index_setter=0)
    modes = ((JMP64m, 0), *product((MOV32rm, MOVSX64rm32), (-32, 0, 48)))
    for (opcode, bias), addend, existing, full in product(modes, (0, -9), (False, True), (False, True)):
        probe.table_edits(opcode, bias, addend, existing, full)
        key = "absolute" if opcode == JMP64m else "pic_nonzero_displacement" if bias else "pic_zero_displacement"
        counts[key] += 1
    for (opcode, known), index in product(((JMP64r, True), (CALL64r, False), (LEA64r, False)), (0, 0xFE12)):
        probe.set_index(opcode, index, known)
        counts["index_setter"] += 1
    return counts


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(JumpAnnotationProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
