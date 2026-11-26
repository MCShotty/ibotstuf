"""Replay Intel's x86 instruction shortener on synthetic MC instructions."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RCX,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.x86_shortening import ANNOTATION_MARKER, IMMEDIATE, shorten_opcode
from .audit_intel_icp_builders import (
    BuilderProbe, CONTEXT, DATA, INST, OPCODE_INDEX, OPCODE_TEXT, OPERANDS,
    RBP, REGISTER_DESCS, REGISTER_TEXT, RSP, VTABLE,
)
from .audit_intel_pass_dispatch import (
    REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target,
)


SHORTEN = 0x3A2670
IMMEDIATE_MAP = 0x8760F0
DESCRIPTORS = 0x18A3080
OPCODE_COUNT = 0x4D69
IMPLICIT_REGISTER_DATA = (0x18AB740, 0x18ABCFC)
ANALYSIS_VTABLE = 0x1902508
STRIP_ADDRESS_SIZE = 0x220C8C8
INDEX_CALL, INDEX_RESUME = 0x3B1B4D, 0x3B1B61
METHODS = {
    "memory_operand": (VTABLE, 0x4D0, 0x39F1B0),
    "is_branch": (VTABLE, 0x18, 0x39B9C0),
    "short_branch_opcode": (VTABLE, 0xC0, 0x3AE410),
    "shorten": (VTABLE, 0x6E8, SHORTEN),
    "descriptor_is_branch": (ANALYSIS_VTABLE, 0x18, 0x2DB610),
}
CODE = {
    "needs_address_size": (0x2D9AF0, 0x2D9C83),
    "uses_16_bit_address_register": (0x2D9A50, 0x2D9AEB),
    "operand_bias": (0x2DB010, 0x2DB13B),
    "encoding_operand_bias": (0x2DB140, 0x2DB168),
    "memory_operand": (0x39F1B0, 0x39F2E5),
    "is_branch": (0x39B9C0, 0x39BA07),
    "descriptor_is_branch": (0x2DB610, 0x2DB62B),
    "is_tail_call": (0x30E470, 0x30E537),
    "short_branch_opcode": (0x3AE410, 0x3AE437),
    "shorten": (SHORTEN, 0x3A28A4),
    "short_immediate_opcode": (IMMEDIATE_MAP, 0x87680D),
}
TABLES = {
    "memory_operand_dispatch": (0x39F2E8, 0x39F38C),
    "short_immediate_dispatch": (0x876810, 0x876EEC),
}
READ_ONLY = {
    "16_bit_address_registers": (0x18038D0, 0x18038FF),
    "32_bit_address_registers": (0x1803F50, 0x1803F7D),
    "instruction_descriptors": (DESCRIPTORS - 32 * (OPCODE_COUNT - 1), DESCRIPTORS + 32),
    "operand_descriptors": (DESCRIPTORS + 32, 0x18AB720),
}
SETUP = {
    "address_size_option": (0x216AE8, 0x216B27),
    "catalog_setup": (0x2DDF6D, 0x2DDFA1),
    "register_analysis_factory": (0x2DFE31, 0x2DFE8B),
    "construct_analysis": (0x2DFDB8, 0x2DFDC6),
    "call_analysis_factory": (0x2F9130, 0x2F914F),
    "pass_analysis_to_context": (0x2F954A, 0x2F9553),
    "load_analysis_argument": (0x2FC970, 0x2FC9CE),
    "set_context_analysis": (0x2FD06A, 0x2FD081),
    "pass_analysis_to_builder": (0x1392D9, 0x13930A),
    "set_builder_fields": (0x399B6C, 0x399BA8),
    "index_shortening_call": (INDEX_CALL, INDEX_RESUME),
}

BUILDER, MC_ANALYSIS, MC_INFO, SUBTARGET = (DATA + offset for offset in (0x900, 0xB80, 0xBA0, 0xC00))
RETURN = DATA + 0x1A00
REGISTER = 1
SYMBOL = 5
ADDRESS_SIZE_PREFIX = 2
MASK64 = (1 << 64) - 1
STORE_LOCATION = 0x2468


def observe_sites(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, {**SETUP, **CODE})
    for site, target in (
        (0x216B20, STRIP_ADDRESS_SIZE), (0x3A2696, STRIP_ADDRESS_SIZE),
        (0x2DDF6D, DESCRIPTORS), (0x2DDF7B, OPCODE_INDEX), (0x2DDF86, OPCODE_TEXT),
        (0x2DFE31, 0x2DFDA0), (0x2DFDB8, ANALYSIS_VTABLE),
    ):
        operand = 0 if site in (0x216B20, 0x3A2696) else 1
        assert rip_target(instructions[site], operand) == target
    option = image.get_string_at_rva(rip_target(instructions[0x216AE8], 1)).decode("ascii")
    assert option == "x86-strip-redundant-address-size"
    assert instructions[0x216B20].operands[1].imm == 1
    for site, mnemonic, operands in (
        (0x2DDF95, "mov", "dword ptr [rax + 0x28], 0x4d69"),
        (0x2DFE87, "mov", "qword ptr [rax + 0x48], r11"),
        (0x2F9130, "mov", "rax, qword ptr [r15 + 0x48]"),
        (0x2F913D, "call", "rax"),
        (0x2F913F, "mov", "qword ptr [rbp], rax"),
        (0x2F954A, "lea", "rax, [rbp]"),
        (0x2F954E, "mov", "qword ptr [rsp + 0x60], rax"),
        (0x2FC9B5, "mov", "rax, qword ptr [rsp + 0x140]"),
        (0x2FC9C9, "mov", "qword ptr [rsp + 0x58], rax"),
        (0x2FD06A, "mov", "rcx, qword ptr [rsp + 0x58]"),
        (0x2FD07A, "mov", "qword ptr [rdi + 0x3e0], rax"),
        (0x1392F5, "mov", "rdx, qword ptr [rsi + 0x3e0]"),
        (0x399B79, "mov", "qword ptr [rsi + 0x50], rax"),
        (0x399BA0, "mov", "qword ptr [rsi + 0x58], r13"),
        (0x3B1B5B, "call", "qword ptr [rax + 0x6e8]"),
        (0x3A27DB, "movsxd", "rax, edx"),
        (0x3A288A, "movsx", "rax, dl"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)

    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    relocations = {e.rva for group in image.DIRECTORY_ENTRY_BASERELOC for e in group.entries if e.type == 10}
    base = image.OPTIONAL_HEADER.ImageBase
    methods = {}
    for name, (table, slot, rva) in METHODS.items():
        assert table + slot in relocations
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == base + rva
        methods[name] = dict(vtable=table, slot=slot, rva=rva)
    data = {
        role: dict(start_rva=start, end_rva=end, sha256=hashlib.sha256(read_rva(image, start, end - start)).hexdigest())
        for role, (start, end) in {**TABLES, **READ_ONLY}.items()
    }
    return dict(ranges=ranges, data=data, methods=methods, option=dict(name=option, default=True))


def map_ranges(machine, image, ranges, protection, *, reuse_pages=False):
    pages = {page for start, end in ranges for page in range(start & -0x1000, end, 0x1000)}
    if reuse_pages:
        mapped = {page for start, end, _ in machine.mem_regions() for page in range(start, end + 1, 0x1000)}
        pages.difference_update(mapped)
    for page in sorted(pages):
        machine.mem_map(page, 0x1000, protection)
    for start, end in ranges:
        machine.mem_write(start, read_rva(image, start, end - start))


class ShorteningProbe(BuilderProbe):
    stack_pointer = RSP

    def __init__(self, image):
        super().__init__(image)
        self.image = image
        self.opcode_indices = read_rva(image, OPCODE_INDEX, OPCODE_COUNT * 4)
        map_ranges(self.machine, image, (*CODE.values(), *TABLES.values()), UC_PROT_READ | UC_PROT_EXEC)
        slots = [(table + slot, table + slot + 8) for table, slot, _ in METHODS.values()]
        map_ranges(self.machine, image, (*READ_ONLY.values(), IMPLICIT_REGISTER_DATA, *slots), UC_PROT_READ)
        for table, slot, rva in METHODS.values():
            self.put(table + slot, "Q", rva)
        self.put(BUILDER, "Q", VTABLE)
        self.put(BUILDER + 0x50, "QQ", MC_ANALYSIS, MC_INFO)
        self.put(MC_ANALYSIS, "QQ", ANALYSIS_VTABLE, MC_INFO)
        self.put(MC_INFO, "Q", DESCRIPTORS)
        self.put(SUBTARGET + 0xE0, "QQ", 0, 2)
        self.put(STRIP_ADDRESS_SIZE, "B", 1)
        self.put(CONTEXT + 0xD0, "Q", SUBTARGET)
        self.put(RBP + 0x40, "Q", BUILDER)
        self.machine.hook_add(UC_HOOK_CODE, self.stop_at_end, begin=INDEX_RESUME, end=INDEX_RESUME)

    def call(self, start, registers, *, count=512):
        self.put(self.stack_pointer, "Q", RETURN)
        self.machine.reg_write(UC_X86_REG_RSP, self.stack_pointer)
        for register, value in registers:
            self.machine.reg_write(register, value)
        self.machine.emu_start(start, RETURN, count=count)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN, hex(start)
        return self.machine.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF

    def opcode_name(self, opcode):
        assert 0 <= opcode < OPCODE_COUNT, opcode
        offset, = struct.unpack_from("<I", self.opcode_indices, opcode * 4)
        return self.image.get_string_at_rva(OPCODE_TEXT + offset).decode("ascii")

    def immediate_opcodes(self):
        changed = {}
        for opcode in range(OPCODE_COUNT):
            narrowed = self.call(IMMEDIATE_MAP, ((UC_X86_REG_RCX, opcode),))
            if narrowed != opcode:
                changed[self.opcode_name(opcode)] = self.opcode_name(narrowed)
        return changed

    def shorten(self, opcode, operands, flags=0, strip_prefix=True):
        self.put(STRIP_ADDRESS_SIZE, "B", int(strip_prefix))
        self.put(INST, "IIQQII", opcode, flags, STORE_LOCATION, OPERANDS, len(operands), len(operands))
        for index, (kind, value) in enumerate(operands):
            self.put(OPERANDS + 16 * index, "B7xQ", kind, value & MASK64)
        returned = self.call(SHORTEN, (
            (UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, INST), (UC_X86_REG_R8, SUBTARGET),
        )) & 0xFF
        narrowed, new_flags, loc, data, length, capacity = self.get(INST, "IIQQII")
        assert (loc, data, length, capacity) == (STORE_LOCATION, OPERANDS, len(operands), len(operands))
        assert returned == int(narrowed != opcode)
        output_operands = tuple(self.get(OPERANDS + 16 * index, "B7xq") for index in range(length))
        return self.opcode_name(narrowed), new_flags, output_operands

    def check_index_shortening(self, immediate):
        operands = self.get(OPERANDS, "B7xQB7xq")
        self.run(INDEX_CALL, INDEX_RESUME, (
            (UC_X86_REG_RSP, RSP - 8), (UC_X86_REG_RDX, INST), (UC_X86_REG_R15, CONTEXT),
        ))
        assert self.get(INST, "I") == ((0x4FD if -128 <= immediate <= 127 else 0x4FC),)
        assert self.get(INST + 8, "Q") == (STORE_LOCATION,)
        assert self.get(INST + 0x18, "I") == (2,)
        assert self.get(OPERANDS, "B7xQB7xq") == operands


def memory_operands(base, index):
    return ((REGISTER, base), (IMMEDIATE, 1), (REGISTER, index), (IMMEDIATE, 0), (REGISTER, 0))


def compare(probe, short_immediates):
    reg = ((REGISTER, 0x79),)
    memory = memory_operands(0x35, 0)
    branch = ((SYMBOL, 0x1000),)
    condition = ((IMMEDIATE, 4),)
    annotation = ((ANNOTATION_MARKER, 0), (IMMEDIATE, 9999), (IMMEDIATE, 17))
    immediate_counts = {}
    cases = (
        (0x4FC, "CMP64ri32", "CMP64ri8", reg, 8),
        (0x4F9, "CMP64mi32", "CMP64mi8", memory, 8),
        (0x9EE, "MOV64ri", "MOV64ri32", reg, 32),
    )
    for opcode, name, short, base_operands, bits in cases:
        assert probe.opcode_name(opcode) == name
        limit = 1 << (bits - 1)
        immediates = (-limit - 1, -limit, -limit + 1, -1, 0, limit - 1, limit, 2 * limit - 1)
        values = (*((IMMEDIATE, value) for value in immediates), (SYMBOL, 0x1000))
        immediate_counts[name] = dict(narrowed=0, unchanged=0)
        for operand, trailing in product(values, ((), annotation)):
            operands = base_operands + (operand,) + trailing
            expected = short if operand[0] == IMMEDIATE and -limit <= operand[1] < limit else name
            assert shorten_opcode(name, operands, short_immediates) == expected
            assert probe.shorten(opcode, operands) == (expected, 0, operands)
            immediate_counts[name]["narrowed" if expected == short else "unchanged"] += 1

    near_branches = (
        (0x797, "JCC_1", "JCC_1", branch + condition), (0x798, "JCC_2", "JCC_1", branch + condition),
        (0x799, "JCC_4", "JCC_1", branch + condition), (0x7AB, "JMP_1", "JMP_1", branch),
        (0x7AC, "JMP_2", "JMP_1", branch), (0x7AD, "JMP_4", "JMP_1", branch),
        (0x7A7, "JMP64r", "JMP64r", reg),
    )
    for opcode, name, short, operands in near_branches:
        assert probe.opcode_name(opcode) == name
        for annotation_kind in (0, 4, 5):
            trailing = () if annotation_kind == 0 else ((ANNOTATION_MARKER, 0), (IMMEDIATE, annotation_kind << 56))
            annotated = operands + trailing
            expected = name if trailing else short
            assert shorten_opcode(name, annotated, short_immediates, branch=not trailing) == expected
            assert probe.shorten(opcode, annotated) == (expected, 0, annotated)

    prefix_cases = (
        (0x35, 0x3B, True, 0, False),  # RBX, RIZ
        (0x18, 0x1E, True, 0, True),   # EBX, EIZ
        (0x35, 0x3B, False, 0, True),
        (0x35, 0x79, True, 0x79, False),
        (0x3A, 0, True, 0, False),     # RIP
        (0x1D, 0, True, 0, True),      # EIP
    )
    for register, name in ((0x35, "RBX"), (0x18, "EBX"), (0x3B, "RIZ"), (0x1E, "EIZ"), (0x3A, "RIP"), (0x1D, "EIP")):
        offset, = struct.unpack("<I", read_rva(probe.image, REGISTER_DESCS + 24 * register, 4))
        assert probe.image.get_string_at_rva(REGISTER_TEXT + offset) == name.encode("ascii")
    for base, index, enabled, expected_index, keep_prefix in prefix_cases:
        for immediate, expected in ((-128, "CMP64mi8"), (128, "CMP64mi32")):
            operands = memory_operands(base, index) + ((IMMEDIATE, immediate),)
            expected_operands = memory_operands(base, expected_index) + ((IMMEDIATE, immediate),)
            flags = 0x10 | ADDRESS_SIZE_PREFIX
            expected_flags = 0x10 | (ADDRESS_SIZE_PREFIX if keep_prefix else 0)
            assert probe.shorten(0x4F9, operands, flags, enabled) == (expected, expected_flags, expected_operands)

    by_index = dict(shortened=0, wide=0, rejected=0)
    probe.put(STRIP_ADDRESS_SIZE, "B", 1)
    immediates = (-(1 << 31) - 1, -(1 << 31), -129, -128, -1, 0, 127, 128, 255, (1 << 31) - 1, 1 << 31, 1 << 32)
    for register, immediate, index in product((0x79, 0x7A), immediates, (0, 1)):
        accepted = probe.index_guard(register, immediate, index, check_shortening=probe.check_index_shortening)
        if accepted:
            by_index["shortened" if -128 <= immediate <= 127 else "wide"] += 1
        else:
            by_index["rejected"] += 1
    return dict(
        typed_immediate_cases=immediate_counts, branch_cases=len(near_branches) * 3,
        address_size_and_index_cases=2 * len(prefix_cases), index_guard_cases=by_index,
    )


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
    sites = observe_sites(args.dll, image)
    probe = ShorteningProbe(image)
    short_immediates = probe.immediate_opcodes()
    assert len(short_immediates) == 219
    result = dict(
        sha256=digest, **sites, opcode_count=OPCODE_COUNT, immediate8_opcodes=short_immediates,
        comparisons=compare(probe, short_immediates),
    )
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
