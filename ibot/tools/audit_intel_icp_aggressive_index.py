"""Replay Intel's qualification for aggressive jump-table index promotion."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RCX,
    UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_R14, UC_X86_REG_R15,
)

from .audit_intel_icp_builders import REGISTER_DESCS, REGISTER_TEXT, VTABLE
from .audit_intel_icp_index_vector import HEAP, IMMEDIATE, INPUT, MARKER, REGISTER, IndexVectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import BUILDER, map_ranges


START, STOP = 0x3539B9, 0x353A96
AGGRESSIVE = 0x2208860
SUPER_REGISTERS, SUPER_REGISTERS_END = 0x1800510, 0x18006E0
REGISTER_COUNT = 0x184
DEFINES_REGISTER, DEFINES_SLOT = 0x310910, 0x730
NAME_IDS = {
    b"PICJumpTableLEA": 0x71,
    b"PICJumpTableRelatedInstr": 0x72,
    b"MovIndexIsSelfDefined": 0x73,
    b"AggressivePromotionByIndex": 0x74,
}
NATIVE = {
    "mode_and_lea_scan": (START, STOP),
    "marked_pair_scan_and_gate": (0x353B42, 0x353E33),
    "register_descriptor_method": (DEFINES_REGISTER, 0x31092D),
    "register_definitions": (0x577DA0, 0x577EE9),
    "super_register_query": (0x30E220, 0x30E2CA),
    "lookup_named_annotation": (0x1425D0, 0x142616),
    "has_typed_annotation": (0x310A10, 0x310A6D),
    "get_or_create_bool_annotation": (0x2AA530, 0x2AA686),
    "append_typed_annotation": (0x172C00, 0x172F30),
}
RANGES = {
    **NATIVE,
    "always_aggressive_initializer": (0x211BA0, 0x211CAB),
    "register_metadata_initializer": (0x2DB7F3, 0x2DB834),
}
REGISTER_DATA = ((REGISTER_DESCS, REGISTER_DESCS + 24 * REGISTER_COUNT), (SUPER_REGISTERS, SUPER_REGISTERS_END))
CALLBACKS = {
    "find_name": 0x1424F0, "intern_name": 0x16D9A0,
    "get_annotation_allocator": 0x172950, "allocate_annotation": 0x281FF0,
}
STACK = 0x1300000
FRAME = STACK + 0x3000
SP = FRAME - 0x100
BC, MRI, STATE, BITS, INSTRUCTIONS, OPERANDS, OWNER = (
    INPUT + offset for offset in (0x2000, 0x2400, 0x2500, 0x2520, 0x2600, 0x2800, 0x2F00)
)
RAX, EAX, RCX, ECX, RDX = 0x33, 0x16, 0x36, 0x19, 0x38
MOVSX64rm32, ADD32rr, ADD64rr, JMP64r, LEA64r = 0xA77, 0x24B, 0x274, 0x7A7, 0x82F


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, literal in (
        (0x211C28, b"icp-jump-tables-always-aggressively-by-index"),
        (0x353A17, b"PICJumpTableLEA"), (0x353B77, b"PICJumpTableRelatedInstr"),
        (0x353D86, b"MovIndexIsSelfDefined"), (0x353DC6, b"AggressivePromotionByIndex"),
        (0x353DFD, b"AggressivePromotionByIndex"),
    ):
        assert image.get_string_at_rva(rip_target(instructions[site], 1)) == literal
    assert rip_target(instructions[0x353CFC], 0) == AGGRESSIVE
    for site, value in ((0x211BB8, 0), (0x211C68, 1)):
        assert rip_target(instructions[site], 0) == AGGRESSIVE and instructions[site].operands[1].imm == value
    assert rip_target(instructions[0x2DB7F3], 1) == REGISTER_DESCS
    assert rip_target(instructions[0x2DB829], 1) == SUPER_REGISTERS
    assert struct.unpack("<Q", read_rva(image, VTABLE + DEFINES_SLOT, 8))[0] == (
        image.OPTIONAL_HEADER.ImageBase + DEFINES_REGISTER
    )
    for register, name in ((RAX, b"RAX"), (EAX, b"EAX"), (RCX, b"RCX"), (ECX, b"ECX"), (RDX, b"RDX")):
        offset, = struct.unpack("<I", read_rva(image, REGISTER_DESCS + 24 * register, 4))
        assert image.get_string_at_rva(REGISTER_TEXT + offset) == name
    register_data = {
        hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
        for start, end in REGISTER_DATA
    }
    return dict(ranges=ranges, default_always_aggressive=True, register_data=register_data, callbacks=CALLBACKS)


class AggressiveIndexProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        new_code = tuple(span for name, span in NATIVE.items() if name != "super_register_query")
        map_ranges(self.machine, image, new_code, UC_PROT_READ | UC_PROT_EXEC)
        map_ranges(self.machine, image, ((REGISTER_DESCS, 0x1803000), REGISTER_DATA[1]), UC_PROT_READ)
        for start, end in (NATIVE["super_register_query"], (0x1803000, REGISTER_DATA[0][1])):
            self.machine.mem_write(start, read_rva(image, start, end - start))
        self.machine.mem_map(STACK, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(AGGRESSIVE & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(0x16D000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for name, address in CALLBACKS.items():
            self.machine.mem_write(address, b"\xc3")
            self.service_hooks[address] = self.machine.hook_add(
                UC_HOOK_CODE, getattr(self, name), begin=address, end=address,
            )
        self.put(BC + 0x3E8, "Q", BUILDER)
        self.put(BUILDER + 0x60, "Q", MRI)
        self.put(MRI, "Q", REGISTER_DESCS)
        self.put(MRI + 0x30, "Q", SUPER_REGISTERS)
        self.put(VTABLE + DEFINES_SLOT, "Q", DEFINES_REGISTER)
        self.put(STATE, "Q", BITS)
        for opcode, name in (
            (MOVSX64rm32, "MOVSX64rm32"), (ADD32rr, "ADD32rr"), (ADD64rr, "ADD64rr"),
            (LEA64r, "LEA64r"), (JMP64r, "JMP64r"),
        ):
            assert self.opcode_name(opcode) == name

    def annotation_id(self, pointer):
        name, length = self.get(pointer, "QQ")
        value = self.image.get_string_at_rva(name)
        assert length == len(value)
        return NAME_IDS[value]

    def find_name(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER
        result = uc.reg_read(UC_X86_REG_RDX)
        self.put(result, "IB", self.annotation_id(uc.reg_read(UC_X86_REG_R8)), 1)
        uc.reg_write(UC_X86_REG_RAX, result)

    def intern_name(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER
        uc.reg_write(UC_X86_REG_RAX, self.annotation_id(uc.reg_read(UC_X86_REG_RDX)))

    def get_annotation_allocator(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER and uc.reg_read(UC_X86_REG_RDX) == 0
        uc.reg_write(UC_X86_REG_RAX, OWNER)

    def allocate_annotation(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == OWNER
        assert (uc.reg_read(UC_X86_REG_RDX), uc.reg_read(UC_X86_REG_R8)) == (16, 8)
        assert self.owner_allocations == 0
        self.owner_allocations += 1
        uc.reg_write(UC_X86_REG_RAX, OWNER)

    def prepare_block(self, pattern, second, self_defined):
        source_index = pattern.index("J") if "J" in pattern else len(pattern)
        slots = pattern if "J" in pattern else pattern + "J"
        pair_index = 0
        address = ((REGISTER, RCX), (IMMEDIATE, 4), (REGISTER, RDX), (IMMEDIATE, 0), (REGISTER, 0))
        for i, entry in enumerate(slots):
            opcode = ADD64rr
            operands = ((REGISTER, RCX),) * 3
            tags = ()
            if entry == "J":
                opcode = JMP64r
                operands = ((REGISTER, RAX if second == EAX else second),)
                if self_defined:
                    tags = (b"MovIndexIsSelfDefined",)
            elif entry == "L":
                opcode = LEA64r
                operands = ((REGISTER, RCX), *address)
                tags = (b"PICJumpTableLEA",)
            elif entry == "R":
                if not pair_index:
                    opcode = MOVSX64rm32
                    operands = ((REGISTER, RAX), *address)
                else:
                    opcode = ADD32rr if second == EAX else ADD64rr
                    operands = ((REGISTER, second), (REGISTER, second), (REGISTER, ECX if second == EAX else RCX))
                pair_index += 1
                tags = (b"PICJumpTableRelatedInstr",)
            operands += ((MARKER, 0),)
            operands += tuple((IMMEDIATE, NAME_IDS[tag] << 56) for tag in tags)
            instruction = INSTRUCTIONS + 32 * i
            self.put_instruction(instruction, OPERANDS + 0x80 * i, opcode, 0, i, operands)
            self.put(instruction + 0x1C, "I", 8)
        return INSTRUCTIONS + 32 * source_index

    def qualify(self, pattern, second, live, *, always, by_target, self_defined, jump_table=True):
        self.heap_cursor = HEAP
        self.allocations = {}
        self.owner_allocations = 0
        self.put(OWNER, "QQ", 0, 0)
        source = self.prepare_block(pattern, second, self_defined)
        before = self.instruction(source)
        self.put(FRAME + 0x80, "QQ", INSTRUCTIONS, INSTRUCTIONS + 32 * len(pattern))
        self.put(FRAME + 0xC8, "QQQ", FRAME + 0x80, source, STATE)
        self.put(FRAME - 0x38, "Q", 0)
        self.put(SP + 0x40, "Q", BC)
        self.put(AGGRESSIVE, "B", int(always))
        self.put(BITS, "Q", sum(1 << register for register in set(live)))
        for reg, value in (
            (UC_X86_REG_RBP, FRAME), (UC_X86_REG_RSP, SP), (UC_X86_REG_RDI, int(jump_table)),
            (UC_X86_REG_R15, 0), (UC_X86_REG_RAX, int(by_target)),
        ):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(START, STOP, count=20000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == STOP and not self.allocations
        after = self.instruction(source)
        assert after[:3] == before[:3] and after[3][:len(before[3])] == before[3]
        has_aggressive = self.owner_allocations == 1
        extra = ((IMMEDIATE, (NAME_IDS[b"AggressivePromotionByIndex"] << 56) | OWNER),) if has_aggressive else ()
        assert after[3] == before[3] + extra and self.get(OWNER + 8, "B") == (int(has_aggressive),)
        flags = tuple(self.machine.reg_read(reg) & 0xFF for reg in (UC_X86_REG_RBX, UC_X86_REG_R14))
        return has_aggressive, flags


def compare(probe):
    patterns = (
        ("RRJ", True), ("LRRJ", True), (".RRJ", True), ("RR", True), ("RRJ.", True),
        ("J", False), ("RJ", False), ("R.RJ", False), ("RR.J", False),
        ("RRRJ", False), ("LLRRJ", False), ("RRJLL", False),
    )
    counts = dict(shape=0, register_state=0, no_jump_table=0)
    for (pattern, qualifies), always, mode, self_defined in product(patterns, (False, True), (False, True), (False, True)):
        actual = probe.qualify(pattern, RDX, (), always=always, by_target=mode, self_defined=self_defined)
        assert actual == (qualifies, (int(mode), int(not mode)) if qualifies else (0, 0))
        counts["shape"] += 1

    for second, always, mode, self_defined in product((RDX, RAX, EAX), (False, True), (False, True), (False, True)):
        live_sets = dict.fromkeys(map(frozenset, ((), (RAX,), (second,), (RAX, second), (RCX,))))
        for live in live_sets:
            conflict = second in live or (second == RDX and RAX in live)
            actual = probe.qualify("LRRJ", second, live, always=always, by_target=mode, self_defined=self_defined)
            expected_flags = (0, 0) if conflict and not always and self_defined else (int(mode), int(not mode))
            assert actual == (always or not conflict, expected_flags)
            counts["register_state"] += 1

    for mode, always in product((False, True), repeat=2):
        actual = probe.qualify("LRRJ", RDX, (RAX, RDX), always=always, by_target=mode,
                               self_defined=True, jump_table=False)
        assert actual == (False, (int(mode), int(not mode)))
        counts["no_jump_table"] += 1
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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(AggressiveIndexProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
