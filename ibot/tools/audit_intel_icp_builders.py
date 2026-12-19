"""Resolve the Intel x86 promotion builders and verify selected guard outputs."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R12, UC_X86_REG_R13,
    UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RBP,
    UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX,
    UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_pass_dispatch import (
    REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target,
)


OPCODE_INDEX, OPCODE_TEXT = 0x18EEAC0, 0x18ABD00
REGISTER_DESCS, REGISTER_TEXT = 0x1800ED0, 0x18007E0
VTABLE = 0x1BA4D90
RELATIVIZER = 0x220C7A0
EXPRESSION_HELPER = 0x2B8F50
RANGES = {
    "attach_builder": (0x139305, 0x13932D),
    "builder_adapter": (0x2EFB80, 0x2EFB99),
    "builder_factory": (0x39AC20, 0x39AC7A),
    "assign_x86_vtable": (0x39B07E, 0x39B091),
    "x86_opcode_catalog": (0x2DDF7B, 0x2DDFA1),
    "x86_register_catalog": (0x2DB7F3, 0x2DB85B),
    "old_sequence_default": (0x2113C8, 0x21140F),
    "relativizer_default": (0x216BE8, 0x216C2F),
    "dispatch_to_builder": (0x35C29D, 0x35C35B),
    "scratch_gate": (0x3B0471, 0x3B048F),
    "scratch_tree_selection": (0x3B05C1, 0x3B067A),
    "by_target_index_annotation": (0x3B0683, 0x3B06B3),
    "legacy_load_relativized": (0x3B07C9, 0x3B07DD),
    "legacy_load_absolute": (0x3B08DE, 0x3B0902),
    "target_branch": (0x3B1114, 0x3B12DE),
    "legacy_symbol_transfer": (0x3B13A3, 0x3B13C0),
    "legacy_register_transfer": (0x3B1405, 0x3B144C),
    "index_register": (0x3B18D7, 0x3B1910),
    "index_compare": (0x3B1A70, 0x3B1B61),
    "index_branch": (0x3B1BDE, 0x3B1C9B),
    "index_reject": (0x3B1DB6, 0x3B1DCA),
}


def observe_sites(path, image):
    indexed, ranges = observe_instruction_ranges(path, image, RANGES)

    def expect(address, mnemonic, operands=None):
        instruction = indexed[address]
        assert instruction.mnemonic == mnemonic, (hex(address), instruction.mnemonic)
        if operands is not None:
            assert instruction.op_str == operands, (hex(address), instruction.op_str)
        return instruction

    def string(address, label):
        value = label.encode("ascii") + b"\0"
        assert read_rva(image, rip_target(expect(address, "lea"), 1), len(value)) == value

    expect(0x139305, "call", "0x2efb80")
    expect(0x139326, "mov", "qword ptr [rsi + 0x3e8], rax")
    expect(0x2EFB94, "jmp", "0x39ac20")
    expect(0x39AC60, "call", "0x39b050")
    assert rip_target(expect(0x39B083, "lea"), 1) == VTABLE
    expect(0x39B08D, "mov", "qword ptr [r13], rax")
    expect(0x35C2C9, "mov", "rcx, qword ptr [rbx + 0x3e8]")
    expect(0x35C2D3, "mov", "r10, qword ptr [rax + 0x9b0]")
    expect(0x35C30A, "mov", "rcx, qword ptr [r8 + 0x3e8]")
    expect(0x35C317, "mov", "r10, qword ptr [rax + 0x9a8]")
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    relocated = {entry.rva for group in image.DIRECTORY_ENTRY_BASERELOC for entry in group.entries if entry.type == 10}
    base = image.OPTIONAL_HEADER.ImageBase
    methods = {}
    for name, slot, rva in (("target", 0x9A8, 0x3B03E0), ("index", 0x9B0, 0x3B18A0), ("shorten", 0x6E8, 0x3A2670)):
        assert VTABLE + slot in relocated
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == base + rva
        methods[name] = dict(slot=slot, rva=rva)

    for address, table in ((0x2DDF7B, OPCODE_INDEX), (0x2DDF86, OPCODE_TEXT),
                           (0x2DB7F3, REGISTER_DESCS), (0x2DB850, REGISTER_TEXT)):
        assert rip_target(expect(address, "lea"), 1) == table
    expect(0x2DDF82, "mov", "qword ptr [rax + 8], rdx")
    expect(0x2DDF8D, "mov", "qword ptr [rax + 0x10], rdx")
    expect(0x2DB7FA, "mov", "qword ptr [rcx], rax")
    expect(0x2DB857, "mov", "qword ptr [rcx + 0x40], rax")
    opcodes = {}
    for opcode, name in (
        (0x454, "CALL64pcrel32"), (0x455, "CALL64r"), (0x4FC, "CMP64ri32"),
        (0x797, "JCC_1"), (0x7A7, "JMP64r"), (0x7AD, "JMP_4"),
        (0x82F, "LEA64r"), (0x9EE, "MOV64ri"),
    ):
        offset, = struct.unpack("<I", read_rva(image, OPCODE_INDEX + opcode * 4, 4))
        assert image.get_string_at_rva(OPCODE_TEXT + offset) == name.encode("ascii")
        opcodes[opcode] = name
    registers = {}
    for register, name in ((0x3A, "RIP"), (0x79, "R10"), (0x7A, "R11")):
        offset, = struct.unpack("<I", read_rva(image, REGISTER_DESCS + register * 24, 4))
        assert image.get_string_at_rva(REGISTER_TEXT + offset) == name.encode("ascii")
        registers[register] = name

    string(0x2113C8, "icp-old-code-sequence")
    string(0x216BE8, "icp-address-relativizer")
    old = expect(0x211408, "mov")
    assert old.operands[1].imm == 1 and rip_target(old, 0) == rip_target(expect(0x35C2FD, "movzx"), 1)
    relative = expect(0x216C28, "mov")
    assert relative.operands[1].imm == 0 and rip_target(relative, 0) == RELATIVIZER
    assert rip_target(expect(0x3B07C9, "cmp"), 0) == RELATIVIZER
    expect(0x3B1122, "je", "0x3b1230")
    expect(0x3B11EA, "mov", "qword ptr [rbp + 0x128], 4")
    expect(0x3B128E, "mov", "qword ptr [rbp + 0x198], 5")
    string(0x3B0688, "JTIndexRegByTarget")
    string(0x3B18D7, "JTIndexReg")
    expect(0x3B1AF7, "movsxd", "rax, ecx")
    expect(0x3B1AFD, "jne", "0x3b1db6")
    expect(0x3B1B5B, "call", "qword ptr [rax + 0x6e8]")
    return dict(ranges=ranges, vtable_rva=VTABLE, methods=methods, opcodes=opcodes, registers=registers,
                defaults={"icp-old-code-sequence": True, "icp-address-relativizer": False})


DATA = 0x1000000
RBP = DATA + 0x1000
RSP = DATA + 0x1808
SOURCE = DATA + 0x100
INST = DATA + 0x200
OPERANDS = DATA + 0x240
INST_VECTOR = DATA + 0x300
TARGET_VECTOR = DATA + 0x380
TARGETS = DATA + 0x400
RESULT = DATA + 0x480
ANNOTATION = DATA + 0x500
CONTEXT = DATA + 0x600
EXPRESSION = DATA + 0x680
TREE = DATA + 0x700
R10_NODE, R11_NODE = TREE + 0x40, TREE + 0x80


class BuilderProbe:
    def __init__(self, image):
        self.machine = Uc(UC_ARCH_X86, UC_MODE_64)
        self.expected_symbol = None
        self.stop = None
        self.machine.mem_map(DATA, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        for page, length in ((0x35C000, 0x1000), (0x3B0000, 0x2000)):
            self.machine.mem_map(page, length)
            for start, end in RANGES.values():
                if page <= start < page + length:
                    self.machine.mem_write(start, read_rva(image, start, end - start))
            self.machine.mem_protect(page, length, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_map(0x220C000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(0x2B8000, 0x1000)
        self.machine.mem_write(EXPRESSION_HELPER, b"\xc3")
        self.machine.mem_protect(0x2B8000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.expression_hook = self.machine.hook_add(
            UC_HOOK_CODE, self.expression, begin=EXPRESSION_HELPER, end=EXPRESSION_HELPER,
        )
        for address in (
            0x35C2AB, 0x35C2F4, 0x3B048F, 0x3B0688, 0x3B06B3, 0x3B0650, 0x3B0675,
            0x3B07DD, 0x3B0902, 0x3B13C0, 0x3B144C, 0x3B1910, 0x3B1920,
            0x3B12DE, 0x3B1613, 0x3B1B4D, 0x3B1C9B, 0x3B1DCA,
        ):
            self.machine.hook_add(UC_HOOK_CODE, self.stop_at_end, begin=address, end=address)

    def put(self, address, fmt, *values):
        self.machine.mem_write(address, struct.pack("<" + fmt, *values))

    def get(self, address, fmt):
        fmt = "<" + fmt
        return struct.unpack(fmt, self.machine.mem_read(address, struct.calcsize(fmt)))

    def stop_at_end(self, uc, address, size, data):
        if address == self.stop:
            uc.emu_stop()

    def expression(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.expected_symbol
        assert uc.reg_read(UC_X86_REG_R8) == CONTEXT
        uc.reg_write(UC_X86_REG_RAX, EXPRESSION)

    def run(self, start, stop, registers=()):
        self.stop = stop
        for register, value in (
            (UC_X86_REG_RSP, RSP), (UC_X86_REG_RBP, RBP), (UC_X86_REG_RBX, 0),
            (UC_X86_REG_RDI, 0), *registers,
        ):
            self.machine.reg_write(register, value)
        self.machine.emu_start(start, 0, count=2048)
        assert self.machine.reg_read(UC_X86_REG_RIP) == stop, hex(start)

    def initialize_instruction(self):
        self.put(INST, "IIQQII", 0, 0, 0, OPERANDS, 0, 4)
        self.put(INST_VECTOR + 8, "Q", INST + 0x20)
        self.put(SOURCE + 8, "Q", 0x2468)

    def index_guard(self, register, immediate, index, *, check_shortening=None):
        self.initialize_instruction()
        self.put(RSP + 0x30, "HHI", register, 0, index)
        self.put(TARGET_VECTOR, "QQ", TARGETS, TARGETS + 32)
        self.put(TARGETS, "QQQQ", 0x3000, 1, 0x4000, 2)
        self.expected_symbol = 0x3000 + index * 0x1000
        self.put(TARGETS + index * 16 + 8, "Q", immediate & UNKNOWN_COUNT)
        self.put(RBP + 0x48, "QQQ", RESULT, SOURCE, TARGET_VECTOR)
        self.put(RESULT, "QQQ", 1, 2, 3)
        accepted = -(1 << 31) <= immediate < (1 << 31)
        self.run(0x3B1A70, 0x3B1B4D if accepted else 0x3B1DCA, [
            (UC_X86_REG_R13, SOURCE), (UC_X86_REG_R14, INST_VECTOR),
        ])
        if not accepted:
            assert self.get(RESULT, "QQQ") == (0, 0, 0)
            return False
        assert self.get(INST, "I") == (0x4FC,)
        assert self.get(INST + 8, "Q") == (0x2468,)
        assert self.get(INST + 0x18, "I") == (2,)
        assert self.get(OPERANDS, "B7xQB7xq") == (1, register, 2, immediate)
        if check_shortening is not None:
            check_shortening(immediate)

        self.put(INST + 0x18, "I", 0)
        self.run(0x3B1BDE, 0x3B1C9B, [
            (UC_X86_REG_R14, INST_VECTOR), (UC_X86_REG_R15, CONTEXT), (UC_X86_REG_R13, index * 2),
        ])
        assert self.get(INST, "I") == (0x797,)
        assert self.get(INST + 8, "Q") == (0x2468,)
        assert self.get(INST + 0x18, "I") == (2,)
        assert self.get(OPERANDS, "B7xQB7xQ") == (5, EXPRESSION, 2, 4)
        return True

    def choose_scratch(self, r10_used, r11_used):
        self.put(TREE + 0x19, "B", 1)
        root = TREE
        if r11_used:
            self.put(R11_NODE, "QQQBBHI", TREE, TREE, TREE, 0, 0, 0, 0x7A)
            root = R11_NODE
        if r10_used:
            self.put(R10_NODE, "QQQBBHI", TREE, TREE, root, 0, 0, 0, 0x79)
            root = R10_NODE
        self.put(TREE + 8, "Q", root)
        self.put(RBP - 0x80, "QQQ", 0, 0, 0)
        self.put(RBP + 0x1F8, "Q", RESULT)
        self.put(RESULT, "QQQ", 1, 2, 3)
        empty = r10_used and r11_used
        self.run(0x3B05C1, 0x3B0650 if empty else 0x3B0675, [
            (UC_X86_REG_RDI, TREE), (UC_X86_REG_R13, 0x79),
        ])
        if empty:
            assert self.get(RESULT, "QQQ") == (0, 0, 0)
            return None
        return self.get(RSP + 0x48, "I")[0]

    def target_condition(self, jump_table, symbol):
        self.initialize_instruction()
        self.put(RBP - 0x58, "Q", int(jump_table))
        self.put(RBP + 0x208, "Q", TARGET_VECTOR)
        self.put(RBP + 0x230, "Q", CONTEXT)
        self.put(TARGET_VECTOR, "QQ", TARGETS, TARGETS + 16)
        self.put(TARGETS, "QQ", symbol, 9)
        self.expected_symbol = symbol if jump_table else 0x5000
        self.run(0x3B1114, 0x3B1613 if jump_table else 0x3B12DE, [
            (UC_X86_REG_RSI, INST + 0x20), (UC_X86_REG_R13, 0), (UC_X86_REG_R15, 0x5000),
        ])
        assert self.get(INST, "I") == (0x797,)
        assert self.get(INST + 0x18, "I") == (2,)
        return self.get(OPERANDS, "B7xQB7xQ")


def compare(image):
    probe = BuilderProbe(image)
    for table, by_target in product((0, 1), repeat=2):
        probe.put(RBP - 0x20, "Q", table)
        probe.put(RSP + 0x60, "B", by_target)
        probe.run(0x35C29D, 0x35C2AB if table and not by_target else 0x35C2F4)

    for old, method_load, table in product((0, 1), repeat=3):
        probe.put(RBP + 0x228, "B", old)
        if old and not method_load and not table:
            stop = 0x3B048F
        else:
            stop = 0x3B0688 if table else 0x3B06B3
        probe.run(0x3B0471, stop, [(UC_X86_REG_RAX, method_load), (UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, table)])

    scratch = {}
    for used10, used11 in product((False, True), repeat=2):
        register = probe.choose_scratch(used10, used11)
        expected = None if used10 and used11 else 0x7A if used10 else 0x79
        assert register == expected
        scratch[f"r10_used={int(used10)},r11_used={int(used11)}"] = register

    for relative, opcode, stop in ((0, 0x9EE, 0x3B0902), (1, 0x82F, 0x3B07DD)):
        probe.put(RELATIVIZER, "B", relative)
        probe.run(0x3B07C9, stop, [(UC_X86_REG_RAX, 0x79), (UC_X86_REG_R13, INST + 0x20)])
        assert probe.get(INST, "I") == (opcode,)

    for tail in (False, True):
        probe.put(RSP + 0x40, "B", int(tail))
        probe.put(RSP + 0x48, "I", 0x7A)
        probe.initialize_instruction()
        probe.run(0x3B13A3, 0x3B13C0, [(UC_X86_REG_RSI, INST), (UC_X86_REG_R12, CONTEXT)])
        assert probe.get(INST, "I") == ((0x7AD if tail else 0x454),)
        probe.run(0x3B1405, 0x3B144C, [(UC_X86_REG_RSI, INST)])
        assert probe.get(INST, "I") == ((0x7A7 if tail else 0x455),)
        assert probe.get(RBP - 0x30, "B7xQ") == (1, 0x7A)

    assert probe.target_condition(False, 0x3000) == (5, EXPRESSION, 2, 5)
    assert probe.target_condition(True, 0x3000) == (5, EXPRESSION, 2, 4)
    assert probe.target_condition(True, 0) == (2, 9, 2, 4)

    for register in (0, 0x79, 0x7A):
        probe.put(ANNOTATION, "H", register)
        probe.put(RESULT, "QQQ", 1, 2, 3)
        probe.run(0x3B18F3, 0x3B1920 if register else 0x3B1910, [
            (UC_X86_REG_RAX, ANNOTATION), (UC_X86_REG_R15, RESULT),
        ])
        assert probe.get(RESULT, "QQQ") == ((1, 2, 3) if register else (0, 0, 0))

    results = dict(accepted=0, rejected=0)
    immediates = (-((1 << 31) + 1), -(1 << 31), -129, -128, -1, 0, 127, 128,
                  255, (1 << 31) - 1, 1 << 31, 1 << 32)
    for register, immediate, index in product((0x79, 0x7A), immediates, (0, 1)):
        accepted = probe.index_guard(register, immediate, index)
        results["accepted" if accepted else "rejected"] += 1
    return dict(dispatch_modes=4, scratch_gates=8, scratch_choices=scratch, address_load_modes=2,
                legacy_transfer_modes=4, target_branch_cases=3,
                index_annotation_cases=3, index_immediate_cases=results)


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
    result = dict(sha256=digest, **observe_sites(args.dll, image), comparisons=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
