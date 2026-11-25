"""Replay Intel's jump-table register selection and option gates."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RAX, UC_X86_REG_RSP

from ibot.reference.promotion import select_jump_table_register
from .audit_intel_icp_builders import RBP, RSP, REGISTER_DESCS, REGISTER_TEXT, VTABLE
from .audit_intel_icp_index_vector import BUILDER, HEAP, IMMEDIATE, INPUT, LOCATION, MARKER, OPERANDS, REGISTER, SOURCE
from .audit_intel_icp_target_vector import TargetVectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


REG_CLASS_TABLE = 0x1758880
REG_CLASS = REG_CLASS_TABLE + 0x960
EFLAGS = 0x1C
MEMORY_OPTION, TARGET_OPTION = 0x2207C10, 0x2207A50
REGISTER_TAG, MODE_TAG = 0x72, 0x73
RANGES = {
    "register_class_initialization": (0x2DB814, 0x2DB81F),
    "flags_register": (0x3A1070, 0x3A1076),
    "register_class": (0x3A1080, 0x3A108B),
    "choose_register_and_write_annotations": (0x35A8AB, 0x35B080),
    "flags_diagnostic": (0x35B2FF, 0x35B306),
    "target_option_initialization": (0x2118E8, 0x21192F),
    "memory_option_initialization": (0x2117D8, 0x21181F),
    "target_gate": (0x35BA5E, 0x35BA7A),
    "memory_gate": (0x35BC2A, 0x35BC5F),
    "has_annotation": (0x310A10, 0x310A6D),
    "read_annotation": (0x2AD620, 0x2AD6A1),
}
METHODS = {"flags_register": (0x548, 0x3A1070), "candidate_class": (0x550, 0x3A1080)}
START = 0x35A8AB
PROCEED, REJECT_FLAGS = 0x35B080, 0x35B0FE
SP = RSP - 8
BC, MRI, STATE, BITS, INITIAL_OWNERS, ANNOTATION_ARENA = (
    INPUT + offset for offset in (0x2200, 0x2680, 0x2700, 0x2720, 0x2780, 0x2800)
)
JUMP_TABLE = (3 << 56) | 0x12340


def register_candidates(image):
    pointer, = struct.unpack("<Q", read_rva(image, REG_CLASS, 8))
    count, = struct.unpack("<H", read_rva(image, REG_CLASS + 0x14, 2))
    assert count == 31
    start = pointer - image.OPTIONAL_HEADER.ImageBase
    entries = struct.unpack(f"<{count}H", read_rva(image, start, 2 * count))
    assert len(set(entries)) == count
    return start, entries


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in (
        (0x2DB814, REG_CLASS_TABLE), (0x211928, TARGET_OPTION), (0x211818, MEMORY_OPTION),
        (0x35BA6D, TARGET_OPTION), (0x35BC53, MEMORY_OPTION),
    ):
        operand = 1 if site == 0x2DB814 else 0
        assert rip_target(instructions[site], operand) == target
    for site, name in (
        (0x2118E8, b"icp-for-jumptable-by-target"),
        (0x2117D8, b"icp-for-jumptable-by-memory"),
        (0x35B2FF, b", cannot clobber flags reg.\n"),
        (0x35AA86, b"JTIndexRegByTarget"),
        (0x35ACB3, b"ByTargetOrIndex"),
    ):
        assert image.get_string_at_rva(rip_target(instructions[site], 1)) == name
    for site in (0x211928, 0x211818):
        assert instructions[site].operands[1].imm == 0
    for site, mnemonic, operands in (
        (0x3A1070, "mov", "eax, 0x1c"),
        (0x3A1084, "add", "rax, 0x960"),
        (0x35AB89, "call", "qword ptr [rax + 0x550]"),
        (0x35B053, "call", "qword ptr [rax + 0x548]"),
        (0x35AD9D, "mov", "byte ptr [rax], 1"),
        (0x35AF2D, "mov", "byte ptr [rax], 0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)

    base = image.OPTIONAL_HEADER.ImageBase
    for slot, body in METHODS.values():
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == base + body
    start, candidates = register_candidates(image)
    names = {}
    for register in (EFLAGS, *candidates):
        offset, = struct.unpack("<I", read_rva(image, REGISTER_DESCS + 24 * register, 4))
        names[register] = image.get_string_at_rva(REGISTER_TEXT + offset).decode("ascii")
    assert names[EFLAGS] == "EFLAGS"
    assert tuple(names[r] for r in candidates) == (
        "RAX", "RCX", "RDX", "RSI", "RDI", "R8", "R9", "R10", "R11",
        *(f"R{i}" for i in range(16, 32)), "RBX", "R14", "R15", "R12", "R13", "RBP",
    )
    return dict(ranges=ranges, methods=METHODS, register_class_rva=REG_CLASS, sequence_rva=start,
                register_names=names, defaults={"icp-for-jumptable-by-target": False, "icp-for-jumptable-by-memory": False})


class JumpRegisterProbe(TargetVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        start, self.candidates = register_candidates(image)
        loaded = (
            RANGES["choose_register_and_write_annotations"], RANGES["flags_register"], RANGES["register_class"],
            RANGES["target_gate"], RANGES["memory_gate"], RANGES["has_annotation"], RANGES["read_annotation"],
        )
        map_ranges(self.machine, image, loaded, UC_PROT_READ | UC_PROT_EXEC)
        map_ranges(self.machine, image, ((REG_CLASS, REG_CLASS + 0x20), (start, start + 2 * len(self.candidates))), UC_PROT_READ)
        self.put(REG_CLASS, "Q", start)
        self.put(BC + 0x3E8, "QQ", BUILDER, MRI)
        self.put(MRI + 0x18, "Q", REG_CLASS_TABLE)
        self.put(STATE, "Q", BITS)
        for slot, body in METHODS.values():
            self.put(VTABLE + slot, "Q", body)

        self.machine.mem_map(0x16D000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_map(0x2207000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for site, handler in (
            (0x16D9A0, self.intern_name), (0x172950, self.get_annotation_allocator),
            (0x281FF0, self.allocate_annotation), (0x28FAA0, self.allocate_annotation),
        ):
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)
        for site in (PROCEED, REJECT_FLAGS, 0x35BB0C, 0x35BA7A, 0x35BE70, 0x35BCE7, 0x35BC5F):
            self.machine.hook_add(UC_HOOK_CODE, self.stop_at_end, begin=site, end=site)

    def intern_name(self, uc, address, size, data):
        name, length = self.get(uc.reg_read(UC_X86_REG_RDX), "QQ")
        word = self.image.get_string_at_rva(name)
        assert length == len(word)
        tag = {b"JTIndexRegByTarget": REGISTER_TAG, b"ByTargetOrIndex": MODE_TAG}[word]
        uc.reg_write(UC_X86_REG_RAX, tag)

    def get_annotation_allocator(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER and uc.reg_read(UC_X86_REG_RDX) == 0
        uc.reg_write(UC_X86_REG_RAX, ANNOTATION_ARENA)

    def allocate_annotation(self, uc, address, size, data):
        args = (uc.reg_read(UC_X86_REG_RCX), uc.reg_read(UC_X86_REG_RDX))
        expected = (ANNOTATION_ARENA, 16) if address == 0x281FF0 else (16, ANNOTATION_ARENA)
        assert args == expected and len(self.owners) < 2
        owner = ANNOTATION_ARENA + 0x10 * len(self.owners)
        self.put(owner, "QQ", 0, 0)
        self.owners.append(owner)
        uc.reg_write(UC_X86_REG_RAX, owner)

    def choose(self, index, used, live, previous, *, missing_state=False):
        bits = [0] * 6
        for register in live:
            bits[register // 64] |= 1 << (register % 64)
        self.put(BITS, "6Q", *bits)
        self.put(RBP + 0xD8, "Q", STATE if not missing_state else 0)
        self.put(RBP + 0xE8, "B", int(missing_state))
        self.put(RBP + 0xB0, "B", 0)
        self.put(SP + 0x60, "H", index)
        self.put(SP + 0x68, "QQ", BC, SOURCE)

        operands = tuple((REGISTER, register) for register in used)
        trailer = ((IMMEDIATE, 0x33), (MARKER, 0), (IMMEDIATE, JUMP_TABLE))
        if previous is not None:
            self.put(INITIAL_OWNERS + 8, "H", 0xFFFF)
            self.put(INITIAL_OWNERS + 0x18, "B", int(previous))
            trailer += ((IMMEDIATE, (REGISTER_TAG << 56) | INITIAL_OWNERS),
                        (IMMEDIATE, (MODE_TAG << 56) | (INITIAL_OWNERS + 0x10)))
        self.put_instruction(SOURCE, OPERANDS, 0x7A7, 0, LOCATION, operands + trailer)
        self.put(SOURCE + 0x1C, "I", 16)
        self.heap_cursor = HEAP
        self.allocations = {}
        self.owners = []
        stop = REJECT_FLAGS if missing_state or EFLAGS in live else PROCEED
        self.run(START, stop, ((UC_X86_REG_RSP, SP),))
        assert len(self.allocations) == 1 + len(set(used))

        actual = self.instruction(SOURCE)[3]
        prefix_length = len(operands) + 3
        assert actual[:prefix_length] == operands + trailer[:3]
        annotations = {value >> 56: value & ((1 << 56) - 1) for _, value in actual[prefix_length:]}
        register, = self.get(annotations[REGISTER_TAG] + 8, "H")
        mode_is_stored = previous is not None or not (register and register == index)
        assert (MODE_TAG in annotations) == mode_is_stored
        assert len(actual) - prefix_length == len(annotations) == 1 + int(mode_is_stored)
        if MODE_TAG in annotations:
            mode, = self.get(annotations[MODE_TAG] + 8, "B")
            assert mode in (0, 1)
        else:
            mode = 0
        return register, bool(mode)

    def check_option_gates(self):
        for by_target, enabled in product((False, True), repeat=2):
            self.put(INITIAL_OWNERS, "B", int(by_target))
            self.put(TARGET_OPTION, "B", int(enabled))
            stop = 0x35BA7A if by_target and not enabled else 0x35BB0C
            self.run(0x35BA5E, stop, ((UC_X86_REG_RAX, INITIAL_OWNERS), (UC_X86_REG_RSP, SP)))
        for jump_table, by_target, has_register, enabled in product((False, True), repeat=4):
            self.put(SP + 0x60, "B", int(by_target))
            self.put(INITIAL_OWNERS, "H", 0x79 if has_register else 0)
            self.put(RBP - 0x20, "Q", int(jump_table))
            self.put(MEMORY_OPTION, "B", int(enabled))
            if jump_table and by_target and not has_register:
                stop = 0x35BCE7 if enabled else 0x35BC5F
            else:
                stop = 0x35BE70
            self.run(0x35BC2A, stop, ((UC_X86_REG_RAX, INITIAL_OWNERS), (UC_X86_REG_RSP, SP)))


def compare(probe):
    counts = dict(candidate_order=0, index_reused_or_blocked=0, exhausted=0, missing_state=0)
    order = probe.candidates
    for position, previous, flags_live in product(range(len(order)), (None, False, True), (False, True)):
        used = order[:min(2, position)]
        live = order[len(used):position] + ((EFLAGS,) if flags_live else ())
        actual = probe.choose(0, used, live, previous)
        assert actual == select_jump_table_register(0, used, live, order, by_target=bool(previous))
        assert actual == (order[position], True)
        counts["candidate_order"] += 1

    for index, (used, live), previous in product(
        (0x79, 0x124, 0x34), (((), ()), ((0x79, 0x79), ()), ((), (0x124, 0x34))), (None, False, True),
    ):
        actual = probe.choose(index, used, live, previous)
        assert actual == select_jump_table_register(index, used, live, order, by_target=bool(previous))
        counts["index_reused_or_blocked"] += 1
    for previous, flags_live in product((None, False, True), (False, True)):
        live = order + ((EFLAGS,) if flags_live else ())
        actual = probe.choose(0x79, (), live, previous)
        assert actual == select_jump_table_register(0x79, (), live, order, by_target=bool(previous))
        assert actual == (0, False)
        counts["exhausted"] += 1
    for previous in (None, False, True):
        assert probe.choose(0x79, (0x33,), (), previous, missing_state=True) == (0x79, bool(previous))
        counts["missing_state"] += 1
    probe.check_option_gates()
    return dict(register_cases=counts, target_option_cases=4, memory_option_cases=16)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(JumpRegisterProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
