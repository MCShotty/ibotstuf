"""Replay Intel's x86 PIC jump-table classifier on decoded instruction sequences."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RCX,
    UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP,
    UC_X86_REG_R12, UC_X86_REG_R13,
)

from .audit_intel_icp_aggressive_index import (
    ADD64rr, BC, EAX, FRAME, INSTRUCTIONS, JMP64r, LEA64r, MOVSX64rm32, MRI, NAME_IDS,
    OWNER, RAX, RCX, RDX, SP, AggressiveIndexProbe,
)
from .audit_intel_icp_builders import OPCODE_INDEX, OPCODE_TEXT, REGISTER_DESCS, REGISTER_TEXT, VTABLE
from .audit_intel_icp_index_vector import BUILDER, HEAP, IMMEDIATE, INPUT, MARKER, REGISTER, SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import DESCRIPTORS, MC_INFO, map_ranges


ANALYZE, MATCH_PIC = 0x3A9130, 0x3B2A10
IS_LEA, IS_LOAD, EVAL_MEMORY = 0x39E370, 0x39E3A0, 0x39F590
MARK_PIC, MARK_STOP = 0x297866, 0x2979DC
METHODS = {
    0x7A0: ANALYZE, 0x410: IS_LEA, 0x438: IS_LOAD, 0x4F0: EVAL_MEMORY,
    0x720: 0x3A2E90, 0x728: 0x3A2EB0, 0x738: 0x3A2ED0,
}
STRLEN = 0x172D390
RANGES = {
    "indirect_branch_classifier": (ANALYZE, 0x3A95CD),
    "match_pic_sequence": (MATCH_PIC, 0x3B2DDD),
    "has_lea_opcode": (IS_LEA, 0x39E37A),
    "is_memory_to_register_move": (IS_LOAD, 0x39E3BA),
    "decode_memory_operand": (EVAL_MEMORY, 0x39F6EA),
    "classify_jump_for_function": (0x2974C0, 0x29759C),
    "write_pic_fetch_annotations": (MARK_PIC, MARK_STOP),
    "pic_displacement_index_and_lea_definition": (0x3A2E90, 0x3A2F0D),
    "attach_original_index": (0x298390, 0x2983F5),
    "set_jump_table_register_annotation": (0x30E900, 0x30E98F),
}
RIP, EDX = 0x3A, 0x1B
MOV32rm, MOV64ri = 0x9DF, 0x9EE
SYMBOL_EXPRESSION = INPUT + 0x2E00
ITERATOR_VTABLE, BEGIN, END = INPUT + 0x2100, INPUT + 0x2150, INPUT + 0x2158
FUNCTION = INPUT + 0x2300
CALLBACK_PAGE = 0x1400000
ITERATOR_SLOTS = {0: "clone", 0x10: "retreat", 0x18: "dereference", 0x20: "equal", 0x28: "destroy"}
ENTRY_SP, RETURN, OUTPUT = SP + 8, FRAME + 0x500, FRAME + 0x200


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x3A93CD, "call", "0x3b2a10"), (0x3B2AF6, "cmp", "eax, 0xa77"),
        (0x3B2AFD, "cmp", "eax, 0x9df"), (0x3B2C4B, "cmp", "qword ptr [rbp - 0x69], 4"),
        (0x3B2D8F, "mov", "byte ptr [r15 + 0x10], 3"), (0x3A9561, "cmp", "rdx, 1"),
        (0x2974CF, "mov", "r15, qword ptr [rax + 0x7a0]"), (0x297576, "call", "r15"),
        (0x297866, "cmp", "sil, 3"), (0x297920, "call", "qword ptr [rax + 0x738]"),
        (0x29798F, "call", "0x2aa530"), (0x2979BF, "call", "0x2aa530"),
        (0x2983DF, "movzx", "r9d, word ptr [rbp - 0x78]"), (0x2983F0, "call", "0x30e900"),
        (0x30E975, "mov", "word ptr [rax], si"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    for site, name in (
        (0x2978D8, b"MovIndexIsSelfDefined"), (0x297939, b"PICJumpTableLEA"),
        (0x29795D, b"PICJumpTableRelatedInstr"), (0x298397, b"JumpTableAddress"), (0x30E93F, b"JTIndexReg"),
    ):
        assert image.get_string_at_rva(rip_target(instructions[site], 1)) == name
    for register, name in ((RIP, b"RIP"), (EDX, b"EDX")):
        offset, = struct.unpack("<I", read_rva(image, REGISTER_DESCS + 24 * register, 4))
        assert image.get_string_at_rva(REGISTER_TEXT + offset) == name
    base = image.OPTIONAL_HEADER.ImageBase
    for slot, body in METHODS.items():
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == base + body
    return dict(ranges=ranges, methods=METHODS, synthetic_iterator_slots=ITERATOR_SLOTS)


class PicClassifierProbe(AggressiveIndexProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (
            RANGES["indirect_branch_classifier"], RANGES["has_lea_opcode"], RANGES["is_memory_to_register_move"],
            RANGES["write_pic_fetch_annotations"],
        ), UC_PROT_READ | UC_PROT_EXEC)
        for key in ("match_pic_sequence", "decode_memory_operand", "pic_displacement_index_and_lea_definition"):
            start, end = RANGES[key]
            self.machine.mem_write(start, read_rva(image, start, end - start))
        map_ranges(self.machine, image, ((0x18AC000, OPCODE_INDEX + 4 * (MOVSX64rm32 + 1)),), UC_PROT_READ)
        self.machine.mem_write(OPCODE_TEXT, read_rva(image, OPCODE_TEXT, 0x18AC000 - OPCODE_TEXT))
        self.put(MC_INFO, "QQQ", DESCRIPTORS, OPCODE_INDEX, OPCODE_TEXT)
        self.put(MRI + 0x10, "I", RIP)
        self.put(FUNCTION + 0xA0, "Q", BC)
        for slot, body in METHODS.items():
            self.put(VTABLE + slot, "Q", body)
        self.machine.mem_map(CALLBACK_PAGE, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for slot, method in ITERATOR_SLOTS.items():
            address = CALLBACK_PAGE + slot
            self.put(ITERATOR_VTABLE + slot, "Q", address)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, getattr(self, method), begin=address, end=address)
        self.machine.mem_map(STRLEN & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_write(STRLEN, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.strlen, begin=STRLEN, end=STRLEN)
        for opcode, name in ((MOV32rm, "MOV32rm"), (MOV64ri, "MOV64ri")):
            assert self.opcode_name(opcode) == name

    def strlen(self, uc, address, size, data):
        name = bytes(uc.mem_read(uc.reg_read(UC_X86_REG_RCX), 32))
        uc.reg_write(UC_X86_REG_RAX, name.index(0))

    def allocate_annotation(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == OWNER
        assert (uc.reg_read(UC_X86_REG_RDX), uc.reg_read(UC_X86_REG_R8)) == (16, 8)
        assert self.owner_allocations < 4
        owner = OWNER + 16 * self.owner_allocations
        self.put(owner, "QQ", 0, 0)
        self.owner_allocations += 1
        uc.reg_write(UC_X86_REG_RAX, owner)

    def iterator(self, index):
        address = self.reserve(16)
        self.put(address, "Q", ITERATOR_VTABLE)
        self.iterators[address] = index
        return address

    def clone(self, uc, address, size, data):
        uc.reg_write(UC_X86_REG_RAX, self.iterator(self.iterators[uc.reg_read(UC_X86_REG_RCX)]))

    def retreat(self, uc, address, size, data):
        iterator = uc.reg_read(UC_X86_REG_RCX)
        assert self.iterators[iterator] > 0
        self.iterators[iterator] -= 1

    def dereference(self, uc, address, size, data):
        position = self.iterators[uc.reg_read(UC_X86_REG_RCX)]
        assert 0 <= position < self.instruction_count
        uc.reg_write(UC_X86_REG_RAX, INSTRUCTIONS + 32 * position)

    def equal(self, uc, address, size, data):
        lhs = self.iterators[uc.reg_read(UC_X86_REG_RCX)]
        rhs = self.iterators[uc.reg_read(UC_X86_REG_RDX)]
        uc.reg_write(UC_X86_REG_RAX, int(lhs == rhs))

    def destroy(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RDX) == 1
        iterator = uc.reg_read(UC_X86_REG_RCX)
        self.iterators.pop(iterator)
        self.allocations.pop(iterator)

    def prepare_range(self, instructions, end, *, locations=None):
        self.heap_cursor = HEAP
        self.allocations = {}
        self.iterators = {}
        self.instruction_count = len(instructions)
        operand_storage = INPUT + 0x2800
        if locations is None:
            locations = range(len(instructions))
        for i, ((opcode, operands), location) in enumerate(zip(instructions, locations, strict=True)):
            address = INSTRUCTIONS + 32 * i
            self.put_instruction(address, operand_storage + 0x80 * i, opcode, 0, location, operands)
            self.put(address + 0x1C, "I", 8)
        self.put(BEGIN, "Q", self.iterator(0))
        self.put(END, "Q", self.iterator(end))

    def classify(self, instructions, *, pointer_width=8, transfer=(JMP64r, ((REGISTER, RAX),)), locations=None):
        jump = INSTRUCTIONS + 32 * len(instructions)
        self.prepare_range((*instructions, transfer), len(instructions), locations=locations)
        self.put(OUTPUT, "7Q", *([0] * 7))
        self.put(ENTRY_SP, "Q", RETURN)
        self.put(ENTRY_SP + 0x28, "8Q", pointer_width, *(OUTPUT + 8 * i for i in range(7)))
        for register, value in (
            (UC_X86_REG_RSP, ENTRY_SP), (UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, jump),
            (UC_X86_REG_R8, BEGIN), (UC_X86_REG_R9, END),
        ):
            self.machine.reg_write(register, value)
        self.machine.emu_start(ANALYZE, RETURN, count=20000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN
        assert not self.iterators and not self.allocations
        return self.machine.reg_read(UC_X86_REG_RAX) & 0xFF, self.get(OUTPUT, "QQQqQQQ")

    def mark_pic(self, kind, values, *, index, lea_register, table_displacement, self_defined, start_address=0x140012000):
        lea, _, _, _, _, add, load = values
        jump = INSTRUCTIONS + 32 * (self.instruction_count - 1)
        original = {address: self.instruction(address) for address in (lea, add, load, jump)}
        self.owner_allocations = 0
        self.put(FRAME - 0x80, "Q", load)
        self.put(FRAME - 0x78, "I", 0)
        self.put(FRAME - 0x70, "Q", lea)
        self.put(FRAME - 0x18, "Q", add)
        self.put(FRAME + 0xC8, "Q", jump)
        self.put(SP + 0x70, "Q", start_address)
        for register, value in (
            (UC_X86_REG_RSP, SP), (UC_X86_REG_RBP, FRAME), (UC_X86_REG_R13, FUNCTION),
            (UC_X86_REG_RSI, kind), (UC_X86_REG_RCX, BC), (UC_X86_REG_RDX, load), (UC_X86_REG_RBX, 0),
        ):
            self.machine.reg_write(register, value)
        self.machine.emu_start(MARK_PIC, MARK_STOP, count=4000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == MARK_STOP and not self.allocations
        if kind == 3:
            marks = {
                lea: b"PICJumpTableLEA", load: b"PICJumpTableRelatedInstr", add: b"PICJumpTableRelatedInstr",
            }
            if self_defined:
                marks[jump] = b"MovIndexIsSelfDefined"
            assert self.get(FRAME - 0x78, "I") == (index,)
            assert self.machine.reg_read(UC_X86_REG_R12) & 0xFFFFFFFF == lea_register
            assert self.machine.reg_read(UC_X86_REG_RDI) == table_displacement & ((1 << 64) - 1)
            assert self.get(SP + 0x70, "Q") == (start_address + table_displacement,)
        else:
            marks = {}
            assert self.get(FRAME - 0x78, "I") == (0,)
        assert self.owner_allocations == len(marks)
        owners = set()
        for address, prior in original.items():
            marked = self.instruction(address)
            assert marked[:3] == prior[:3]
            if address not in marks:
                assert marked[3] == prior[3]
                continue
            assert marked[3][:-2] == prior[3] and marked[3][-2] == (MARKER, 0)
            operand_kind, value = marked[3][-1]
            owner = value & ((1 << 56) - 1)
            assert operand_kind == IMMEDIATE and value >> 56 == NAME_IDS[marks[address]]
            assert self.get(owner + 8, "B") == (1,)
            owners.add(owner)
        assert owners == {OWNER + 16 * i for i in range(len(marks))}


def memory(destination, base, scale, index, displacement, segment=0):
    return ((REGISTER, destination), (REGISTER, base), (IMMEDIATE, scale), (REGISTER, index),
            displacement, (REGISTER, segment))


def compare(probe):
    counts = dict(pic_cases=0, pic_accepted=0, malformed_cases=0, fixed_cases=0, pic_annotations=0)
    add = (ADD64rr, ((REGISTER, RAX), (REGISTER, RAX), (REGISTER, RDX)))
    incidental = (MOV64ri, ((REGISTER, RCX), (IMMEDIATE, 123)))
    relocs = ((SYMBOL, SYMBOL_EXPRESSION), (IMMEDIATE, -128), (IMMEDIATE, 256))
    for swapped, load_opcode, displacement, load_disp, filler in product(
        (False, True), (MOVSX64rm32, MOV32rm), relocs, (0, -64, 256), (False, True),
    ):
        lea_reg, load_reg = (RDX, RAX) if swapped else (RAX, RDX)
        if load_opcode == MOV32rm:
            load_reg = EAX if swapped else EDX
        lea = (LEA64r, memory(lea_reg, RIP, 1, 0, displacement))
        load = (load_opcode, memory(load_reg, lea_reg, 4, RCX, (IMMEDIATE, load_disp)))
        sequence = (lea, incidental, load, incidental, add) if filler else (lea, load, add)
        kind, values = probe.classify(sequence)
        valid = load_opcode == MOVSX64rm32 or swapped
        assert kind == (3 if valid else 0), (swapped, load_opcode, displacement, load_disp, filler)
        if valid:
            disp, expr = (displacement[1], 0) if displacement[0] == IMMEDIATE else (0, displacement[1])
            assert values == (INSTRUCTIONS, RIP, 0, disp, expr, INSTRUCTIONS + 32 * (len(sequence) - 1),
                              INSTRUCTIONS + 32 * (2 if filler else 1))
            counts["pic_accepted"] += 1
        counts["pic_cases"] += 1

    good_lea = memory(RAX, RIP, 1, 0, (IMMEDIATE, 256))
    good_load = memory(RDX, RAX, 4, RCX, (IMMEDIATE, 0))
    for target, operand, value in (
        ("lea", 1, (REGISTER, RCX)), ("lea", 2, (IMMEDIATE, 2)), ("lea", 3, (REGISTER, RCX)),
        ("lea", 5, (REGISTER, RDX)), ("load", 1, (REGISTER, RDX)), ("load", 2, (IMMEDIATE, 8)),
        ("load", 3, (REGISTER, 0)), ("load", 5, (REGISTER, RCX)), ("load", 2, (REGISTER, RCX)),
    ):
        lea, load = list(good_lea), list(good_load)
        (lea if target == "lea" else load)[operand] = value
        kind, values = probe.classify(((LEA64r, lea), (MOVSX64rm32, load), add))
        assert kind == 0 and values[0] == 0, (target, operand, value)
        counts["malformed_cases"] += 1

    for displacement in relocs:
        lea = (LEA64r, memory(RAX, RIP, 1, 0, displacement))
        fixed = (MOVSX64rm32, memory(RDX, RIP, 1, 0, (IMMEDIATE, 256)))
        kind, values = probe.classify((fixed, lea, add))
        assert kind == 6 and values[0] == INSTRUCTIONS + 32 and values[6] == INSTRUCTIONS
        probe.mark_pic(kind, values, index=0, lea_register=RAX, table_displacement=0, self_defined=False)
        counts["fixed_cases"] += 1
    for (lea_reg, load_reg, load_opcode), self_defined, load_disp in product(
        ((RAX, RDX, MOVSX64rm32), (RDX, RAX, MOVSX64rm32), (RDX, EAX, MOV32rm)), (False, True), (0, -64, 256),
    ):
        index = (RAX if load_reg == EAX else load_reg) if self_defined else RCX
        lea = (LEA64r, memory(lea_reg, RIP, 1, 0, (IMMEDIATE, 0)))
        load = (load_opcode, memory(load_reg, lea_reg, 4, index, (IMMEDIATE, load_disp)))
        kind, values = probe.classify((lea, load, add))
        assert kind == 3
        probe.mark_pic(kind, values, index=index, lea_register=lea_reg, table_displacement=load_disp,
                       self_defined=self_defined)
        counts["pic_annotations"] += 1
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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(PicClassifierProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
