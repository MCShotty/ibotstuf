"""Replay Intel's virtual-method fetch classifier and load-elimination gates."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_R15,
)

from .audit_intel_icp_index_vector import BUILDER, IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_pic_classification import (
    BEGIN, END, ENTRY_SP, FRAME, INSTRUCTIONS, JMP64r, MOV64ri, OUTPUT, RAX, RCX, RDX, RETURN,
    RIP, SP, SYMBOL_EXPRESSION, PicClassifierProbe, memory,
)
from .audit_intel_icp_builders import VTABLE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


CLASSIFY = 0x3A95D0
LOAD_ELIMINATION, GATES, PROCEED, STOP = 0x2207CF0, 0x3574D7, 0x3574F0, 0x3585C6
ADD64ri8, ADD64ri32, MOV64rm = 0x26A, 0x265, 0x9F0
CALL64m, CALL64r, JMP64m = 0x452, 0x455, 0x7A4
RBP = 0x34
FETCH_VECTOR, PROFILE_FUNCTION = FRAME + 0x260, FRAME + 0x900
METHODS = {0x7B0: CLASSIFY, 0x440: 0x39E3F0, 0x3D0: 0x39E1E0, 0x3F0: 0x39E240}
NATIVE = {
    "classify_method_fetch": (CLASSIFY, 0x3A9BC0),
    "check_load": (0x39E3F0, 0x39E45F),
    "check_special_load": (0x39E1E0, 0x39E1F7),
    "special_load_width": (0x39E240, 0x39E27C),
    "preconditions": (GATES, PROCEED),
    "insert_fetch_pointer": (0x280930, 0x280A7C),
}
RANGES = {
    **NATIVE,
    "eliminate_loads_initializer": (0x211078, 0x2110B7),
    "select_memory_profile": (0x357885, 0x3578C3),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    name = rip_target(instructions[0x211078], 1)
    assert image.get_string_at_rva(name) == b"icp-eliminate-loads"
    assert rip_target(instructions[0x2110B0], 0) == LOAD_ELIMINATION
    assert instructions[0x2110B0].operands[1].imm == 1
    assert rip_target(instructions[0x3574E4], 0) == LOAD_ELIMINATION
    assert image.get_string_at_rva(rip_target(instructions[0x35788A], 1)) == b"MemoryAccessProfile"
    for site, mnemonic, operands in (
        (0x3574D7, "cmp", "byte ptr [r15 + 0x102], cl"),
        (0x3578A9, "mov", "r8, qword ptr [r8 - 8]"), (0x3578B4, "call", "0x35f320"),
        (0x3A98BC, "call", "qword ptr [rax + 0x440]"),
        (0x3A9AA4, "cmp", "eax, 0x265"), (0x3A9AAB, "cmp", "eax, 0x26a"),
        (0x3A9B2B, "mov", "qword ptr [rsi], r15"), (0x3A9B41, "call", "0x280930"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    for slot, body in METHODS.items():
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + body
    return dict(ranges=ranges, default_eliminate_loads=True, methods=METHODS)


class MethodFetchProbe(PicClassifierProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (NATIVE["preconditions"], NATIVE["insert_fetch_pointer"]),
                   UC_PROT_READ | UC_PROT_EXEC)
        for name, (start, end) in NATIVE.items():
            if name not in {"preconditions", "insert_fetch_pointer"}:
                self.machine.mem_write(start, read_rva(image, start, end - start))
        self.machine.mem_write(0x39E27C, read_rva(image, 0x39E27C, 0x3F))
        self.machine.mem_map(LOAD_ELIMINATION & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for slot, body in METHODS.items():
            self.put(VTABLE + slot, "Q", body)
        for opcode, name in (
            (ADD64ri8, "ADD64ri8"), (ADD64ri32, "ADD64ri32"), (MOV64rm, "MOV64rm"),
            (CALL64m, "CALL64m"), (CALL64r, "CALL64r"), (JMP64m, "JMP64m"),
        ):
            assert self.opcode_name(opcode) == name

    def check_gate(self, profile, enabled):
        self.put(PROFILE_FUNCTION + 0x102, "B", int(profile))
        self.put(LOAD_ELIMINATION, "B", int(enabled))
        for reg, value in ((UC_X86_REG_RSP, SP), (UC_X86_REG_R15, PROFILE_FUNCTION), (UC_X86_REG_RCX, 0)):
            self.machine.reg_write(reg, value)
        stop = PROCEED if profile and enabled else STOP
        self.machine.emu_start(GATES, stop, count=16)
        assert self.machine.reg_read(UC_X86_REG_RIP) == stop

    def classify_fetch(self, instructions, capacity):
        self.prepare_range(instructions, len(instructions))
        storage = self.reserve(capacity * 8) if capacity else 0
        self.put(FETCH_VECTOR, "QQQ", storage, storage, storage + capacity * 8)
        self.put(ENTRY_SP, "Q", RETURN)
        self.put(OUTPUT, "QQq", 0, 0, 0)
        self.put(ENTRY_SP + 0x28, "QQQ", OUTPUT, OUTPUT + 8, OUTPUT + 16)
        for reg, value in (
            (UC_X86_REG_RSP, ENTRY_SP), (UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, BEGIN),
            (UC_X86_REG_R8, END), (UC_X86_REG_R9, FETCH_VECTOR),
        ):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(CLASSIFY, RETURN, count=20000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN and not self.iterators
        begin, end, limit = self.get(FETCH_VECTOR, "QQQ")
        assert begin <= end <= limit and (end - begin) % 8 == 0
        assert self.allocations.keys() == ({begin} if begin else set())
        fetched = tuple((self.get(address, "Q")[0] - INSTRUCTIONS) // 32 for address in range(begin, end, 8))
        accepted = self.machine.reg_read(UC_X86_REG_RAX) & 0xFF
        assert accepted in (0, 1) and (bool(fetched) == bool(accepted))
        return accepted, *self.get(OUTPUT, "QQq"), fetched


def transfer(opcode, register):
    return opcode, ((REGISTER, register),)


def compare(probe):
    counts = dict(preconditions=0, memory_transfer=0, register_transfer=0, rejected=0)
    for profile, enabled in product((False, True), repeat=2):
        probe.check_gate(profile, enabled)
        counts["preconditions"] += 1

    for opcode, offset, capacity in product((CALL64m, JMP64m), (-1024, 0, 1024), (0, 1, 4)):
        operands = memory(0, RAX, 1, 0, (IMMEDIATE, offset))[1:]
        assert probe.classify_fetch(((opcode, operands),), capacity) == (1, RAX, RAX, offset, (0,))
        counts["memory_transfer"] += 1

    for opcode, (add_opcode, addend), offset, capacity, same_register in product(
        (CALL64r, JMP64r), ((ADD64ri8, -128), (ADD64ri8, 127), (ADD64ri32, 8192)),
        (-128, 0, 128), (0, 1, 4), (False, True),
    ):
        method = RAX if same_register else RDX
        add = (add_opcode, ((REGISTER, RAX), (REGISTER, RAX), (IMMEDIATE, addend)))
        load = (MOV64rm, memory(method, RAX, 1, 0, (IMMEDIATE, offset)))
        unrelated = (MOV64ri, ((REGISTER, RCX), (IMMEDIATE, 42)))
        sequence = (add, unrelated, load, unrelated, transfer(opcode, method))
        expected = (1, RAX, method, offset, (2,)) if offset else (1, RAX, method, addend, (0, 2))
        assert probe.classify_fetch(sequence, capacity) == expected
        counts["register_transfer"] += 1
    for opcode, capacity in product((CALL64r, JMP64r), (0, 1, 4)):
        load = (MOV64rm, memory(RDX, RAX, 1, 0, (IMMEDIATE, 0)))
        assert probe.classify_fetch((load, transfer(opcode, RDX)), capacity) == (1, RAX, RDX, 0, (0,))
        counts["register_transfer"] += 1

    for base, scale, index, displacement, segment in (
        (RBP, 1, 0, (IMMEDIATE, 0), 0), (RIP, 1, 0, (IMMEDIATE, 0), 0), (0, 1, 0, (IMMEDIATE, 0), 0),
        (RAX, 2, 0, (IMMEDIATE, 0), 0), (RAX, 1, RCX, (IMMEDIATE, 0), 0),
        (RAX, 1, 0, (IMMEDIATE, 0), RCX), (RAX, 1, 0, (SYMBOL, SYMBOL_EXPRESSION), 0),
    ):
        operands = memory(RDX, base, scale, index, displacement, segment)
        sequences = (((CALL64m, operands[1:]),), ((MOV64rm, operands), transfer(CALL64r, RDX)))
        for sequence in sequences:
            accepted, _, _, _, fetched = probe.classify_fetch(sequence, 0)
            assert not accepted and not fetched
            counts["rejected"] += 1
    load = (MOV64rm, memory(RDX, RAX, 1, 0, (IMMEDIATE, 64)))
    clobber = (MOV64ri, ((REGISTER, RDX), (IMMEDIATE, 0)))
    for sequence in (
        (transfer(CALL64r, RIP),), (transfer(CALL64r, RBP),), (transfer(CALL64r, RDX),),
        (load, clobber, transfer(CALL64r, RDX)),
        ((0x454, ((SYMBOL, SYMBOL_EXPRESSION),)),),
    ):
        accepted, _, _, _, fetched = probe.classify_fetch(sequence, 0)
        assert not accepted and not fetched
        counts["rejected"] += 1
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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(MethodFetchProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
