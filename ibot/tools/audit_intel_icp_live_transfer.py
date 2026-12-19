"""Replay Intel's block exit seeds and backward register transfer for ordinary x86 instructions."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_aggressive_index import ADD64rr, EAX, ECX, RAX, RCX, RDX, REGISTER_COUNT
from .audit_intel_icp_builders import REGISTER_DESCS, REGISTER_TEXT, VTABLE
from .audit_intel_icp_index_handoff import IndexHandoffProbe
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, OPERANDS, REGISTER, SOURCE, SYMBOL
from .audit_intel_icp_jump_registers import EFLAGS
from .audit_intel_icp_jump_validation import BC
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, MC_INFO


EXIT_MASK, TRANSFER = 0x35E6C0, 0x35E8B0
ABI_OPTION, MEMSET = 0x21D5A48, 0x172CE00
WORD_COUNT = (REGISTER_COUNT + 63) // 64
FIXTURES = 0x1400000
ANALYSIS, BLOCK, ENTRY, EXIT, EXIT_WORDS, ALL_ALIASES, DEFINED_ALIASES, WORDS = (
    FIXTURES + offset for offset in (0, 0x100, 0x200, 0x280, 0x300, 0x1000, 0x8000, 0xF000)
)
RETURN_ROOTS = (RAX, RDX, RCX, 0x87, 0x88)
PRESERVED_ROOTS = (0x35, 0x34, 0x7B, 0x7C, 0x7D, 0x7E)
METHODS = {
    "aliases": (0x608, 0x30EF10),
    "return_registers": (0x628, 0x39FBD0),
    "preserved_registers": (0x618, 0x39FA30),
    "flags_register": (0x548, 0x3A1070),
    "defined_registers": (0x690, 0x30FFC0),
    "is_call": (0xE0, 0x39A130),
    "is_pseudo": (0x3B8, 0x39E130),
    "is_cfi": (0x8F8, 0x39A340),
    "copy_pseudo": (0x468, 0x39E4D0),
}
RANGES = {
    "initialize_live_out": (EXIT_MASK, 0x35E8AD),
    "backward_instruction_transfer": (TRANSFER, 0x35F0C7),
    "aliases": (0x30EF10, 0x30EF36),
    "return_registers": (0x39FBD0, 0x39FC82),
    "preserved_registers": (0x39FA30, 0x39FB01),
    "flags_register": (0x3A1070, 0x3A1076),
    "defined_registers": (0x30FFC0, 0x3102F2),
    "is_call": (0x39A130, 0x39A175),
    "is_pseudo": (0x39E130, 0x39E14D),
    "is_cfi": (0x39A340, 0x39A347),
    "copy_pseudo": (0x39E4D0, 0x39E4F5),
    "descriptor_is_call": (0x2DB6B0, 0x2DB6CB),
    "fill_words": (0x30DE80, 0x30DFDD),
    "union_bits": (0x30E0B0, 0x30E21D),
    "copy_words": (0x277700, 0x2777BE),
    "assign_words": (0x2777C0, 0x2778DA),
    "invert_bits": (0x352670, 0x352719),
}
OPTION_RANGE = (0x2320F6, 0x23213C)
REGISTER_COUNT_RANGE = (0x2DB804, 0x2DB814)
IMPLICIT_REGISTERS = (0x18AB720, 0x18AB9B0)
NEW_PAGES = (0x277000, 0x30D000, 0x30F000, 0x352000, 0x35E000, 0x35F000, 0x39E000, 0x3A1000)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(
        path, image, {**RANGES, "assume_abi_option": OPTION_RANGE, "register_count": REGISTER_COUNT_RANGE},
    )
    assert image.get_string_at_rva(rip_target(instructions[0x2320F6], 1)) == b"assume-abi"
    assert rip_target(instructions[0x232102], 0) == ABI_OPTION and instructions[0x232102].operands[1].imm == 0
    assert instructions[0x2DB804].operands[1].imm == REGISTER_COUNT
    for site, mnemonic, operands in (
        (0x35E6F5, "cmp", "dword ptr [r8 + 0x30], edi"),
        (0x35E73B, "call", "qword ptr [rax + 0x628]"), (0x35E753, "call", "qword ptr [rax + 0x618]"),
        (0x35E82E, "btr", "rax, r8"), (0x35E985, "call", "qword ptr [rax + 0x690]"),
        (0x35EB9C, "and", "qword ptr [rdx], rcx"),
        (0x35EDC2, "call", "qword ptr [rax + 0x608]"), (0x35F072, "call", "0x30e0b0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    base = image.OPTIONAL_HEADER.ImageBase
    for slot, body in METHODS.values():
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == base + body
    assert struct.unpack("<Q", read_rva(image, ANALYSIS_VTABLE + 0x38, 8))[0] == base + 0x2DB6B0

    def register_name(register):
        offset, = struct.unpack("<I", read_rva(image, REGISTER_DESCS + 24 * register, 4))
        return image.get_string_at_rva(REGISTER_TEXT + offset).decode("ascii")

    for sites, registers in (
        ((0x39FBE0, 0x39FBFF, 0x39FC1E, 0x39FC3D, 0x39FC5C), RETURN_ROOTS),
        ((0x39FA40, 0x39FA5F, 0x39FA7E, 0x39FA9D, 0x39FABC, 0x39FADB), PRESERVED_ROOTS),
    ):
        assert tuple(instructions[site].operands[1].imm for site in sites) == registers
    implicit_start, implicit_end = IMPLICIT_REGISTERS
    return dict(ranges=ranges, methods=METHODS, assume_abi_default=False, register_count=REGISTER_COUNT,
                implicit_register_data_sha256=hashlib.sha256(
                    read_rva(image, implicit_start, implicit_end - implicit_start),
                ).hexdigest(),
                return_registers=list(map(register_name, RETURN_ROOTS)),
                preserved_registers=list(map(register_name, PRESERVED_ROOTS)),
                synthetic_inputs=["live-out mask", "register alias caches", "CRT byte fill"])


def words(registers):
    result = [0] * WORD_COUNT
    for register in registers:
        result[register // 64] |= 1 << (register % 64)
    return tuple(result)


class LiveTransferProbe(IndexHandoffProbe):
    max_fill = WORD_COUNT * 8

    def __init__(self, image):
        super().__init__(image)
        for page in NEW_PAGES:
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for start, end in RANGES.values():
            self.machine.mem_write(start, read_rva(image, start, end - start))
        start, end = IMPLICIT_REGISTERS
        self.machine.mem_write(start, read_rva(image, start, end - start))
        self.machine.mem_map(ABI_OPTION & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(FIXTURES, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(BUILDER + 0x1A8, "Q", ALL_ALIASES)
        self.put(BUILDER + 0x1C0, "Q", DEFINED_ALIASES)
        self.put(ANALYSIS_VTABLE + 0x38, "Q", 0x2DB6B0)
        for slot, body in METHODS.values():
            self.put(VTABLE + slot, "Q", body)
        self.machine.mem_write(MEMSET, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.fill, begin=MEMSET, end=MEMSET)

    def fill(self, uc, address, size, data):
        target = uc.reg_read(UC_X86_REG_RCX)
        length = uc.reg_read(UC_X86_REG_R8)
        value = uc.reg_read(UC_X86_REG_RDX) & 0xFF
        assert length <= self.max_fill
        uc.mem_write(target, bytes((value,)) * length)
        uc.reg_write(UC_X86_REG_RAX, target)

    def put_mask(self, address, buffer, mask):
        self.put(address, "QII", buffer, WORD_COUNT, WORD_COUNT)
        self.put(address + 0x40, "I", REGISTER_COUNT)
        self.put(buffer, f"{WORD_COUNT}Q", *words(mask))

    def seed_aliases(self, expand, extra_registers=()):
        registers = sorted({EAX, ECX, EFLAGS, 0x3D, *RETURN_ROOTS, *PRESERVED_ROOTS, *extra_registers})
        self.use_aliases = {reg: {reg} for reg in registers}
        self.def_aliases = {reg: {reg} for reg in registers}
        if expand:
            for wide, narrow in ((RAX, EAX), (RCX, ECX)):
                self.use_aliases[wide].add(narrow)
                self.use_aliases[narrow].add(wide)
                self.def_aliases[wide].add(narrow)
        for pos, register in enumerate(registers):
            buffer = WORDS + 0x80 * pos
            self.put_mask(ALL_ALIASES + 72 * register, buffer, self.use_aliases[register])
            self.put_mask(DEFINED_ALIASES + 72 * register, buffer + 0x40, self.def_aliases[register])

    def setup_analysis(self, abi):
        self.setup()
        self.put(BC + 0x3C8, "Q", MC_INFO)
        self.put(BC + 0x3E8, "Q", BUILDER)
        self.put(ANALYSIS + 0x10, "Q", BC)
        self.put(ANALYSIS + 0x88, "H", REGISTER_COUNT)
        self.put(ABI_OPTION, "B", int(abi))

    def check_mask(self, address, expected):
        data, count, capacity = self.get(address, "QII")
        assert self.get(address + 0x40, "I") == (REGISTER_COUNT,)
        assert count == WORD_COUNT <= capacity and data != address + 0x10
        assert self.get(data, f"{WORD_COUNT}Q") == words(expected)

    def initial_exit(self, successors, abi):
        self.setup_analysis(abi)
        self.put(BLOCK + 0x30, "I", successors)
        assert self.invoke(EXIT_MASK, ANALYSIS, ENTRY, BLOCK) == ENTRY
        expected = set()
        if successors == 0:
            expected = (set().union(*(self.use_aliases[reg] for reg in (*RETURN_ROOTS, *PRESERVED_ROOTS)))
                        if abi else set(range(REGISTER_COUNT)) - {EFLAGS})
        self.check_mask(ENTRY, expected)

    def transfer(self, opcode, name, operands, defined, used, live, abi):
        self.setup_analysis(abi)
        assert self.opcode_name(opcode) == name
        if name != "CFI_INSTRUCTION":
            operands += ((MARKER, 0), (IMMEDIATE, 0x12345))
        self.prepare_instruction(SOURCE, OPERANDS, opcode, operands)
        previous = self.instruction(SOURCE)
        self.put_mask(EXIT, EXIT_WORDS, live)
        assert self.invoke(TRANSFER, ANALYSIS, ENTRY, SOURCE, EXIT) == ENTRY
        killed = set().union(*(self.def_aliases[reg] for reg in defined))
        generated = set().union(*(self.use_aliases[reg] for reg in used))
        self.check_mask(ENTRY, (set(live) - killed) | generated)
        self.check_mask(EXIT, live)
        assert self.instruction(SOURCE) == previous


def compare(probe):
    def reg(value):
        return REGISTER, value

    inputs = (
        (0x9F1, "MOV64rr", (reg(RAX), reg(RDX)), (RAX,), (RDX,)),
        (ADD64rr, "ADD64rr", (reg(RAX), reg(RAX), reg(RCX)), (RAX, EFLAGS), (RAX, RCX)),
        (0x1DC, "ADC64rr", (reg(RAX), reg(RAX), reg(RCX)), (RAX, EFLAGS), (RAX, RCX, EFLAGS)),
        (0x4FC, "CMP64ri32", (reg(RAX), (IMMEDIATE, 128)), (EFLAGS,), (RAX,)),
        (0x797, "JCC_1", ((SYMBOL, 0), (IMMEDIATE, 4)), (), (EFLAGS,)),
        (0x7A7, "JMP64r", (reg(RCX),), (), (RCX,)),
        (0x831, "LEAVE64", (), (0x34, 0x3D), (0x34, 0x3D)),
        (0xB04, "NOOP", (), (), ()),
        (3, "CFI_INSTRUCTION", ((IMMEDIATE, 1),), (), ()),
    )
    live_sets = ((), (RAX, EAX), (RCX, ECX), (RAX, EFLAGS), (0x34, 0x3D), (RDX, 130, REGISTER_COUNT - 1))
    counts = dict(exit_seed=0, ordinary_instructions=0, cfi=0)
    for aliases in (False, True):
        probe.seed_aliases(aliases)
        for successors, abi in product((0, 1, 2, 8), (False, True)):
            probe.initial_exit(successors, abi)
            counts["exit_seed"] += 1
        for instruction, live, abi in product(inputs, live_sets, (False, True)):
            probe.transfer(*instruction, live, abi)
            counts["cfi" if instruction[0] == 3 else "ordinary_instructions"] += 1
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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(LiveTransferProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
