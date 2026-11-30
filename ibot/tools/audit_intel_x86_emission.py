"""Verify x86 guard encoding, branch relaxation, and fixups in the Intel DLL."""

import argparse
from dataclasses import dataclass
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.x86_relaxation import fixup_needs_relaxation, pc_relative_displacement, widened_branch
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_pass_dispatch import (
    REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target,
)
from .audit_intel_x86_shortening import (
    DATA, INST, MC_INFO, OPCODE_COUNT, OPERANDS, RSP, STORE_LOCATION, SUBTARGET,
    IMMEDIATE, MASK64, REGISTER, SYMBOL, ShorteningProbe, map_ranges,
)


ENCODER_VTABLE, BACKEND_VTABLE = 0x1D2B2A8, 0x1D2B700
REGISTER_ENCODINGS = 0x1808070
SIB_SCALE_ENCODINGS = 0x1D2B2E0
LONG_IMMEDIATE_MAP = 0x876EF0
METHODS = {
    "encode": (ENCODER_VTABLE, 0x10, 0x768A20),
    "fixup_kind_info": (BACKEND_VTABLE, 0x38, 0x76F860),
    "apply_fixup": (BACKEND_VTABLE, 0x68, 0x76F8A0),
    "may_need_relaxation": (BACKEND_VTABLE, 0x70, 0x76FC50),
    "fixup_needs_relaxation": (BACKEND_VTABLE, 0x78, 0x307190),
    "resolved_value_needs_relaxation": (BACKEND_VTABLE, 0x80, 0x76FCD0),
    "relax_instruction": (BACKEND_VTABLE, 0x88, 0x76FCE0),
}
RANGES = {
    "frontend_triple": (0x13906E, 0x1390B1),
    "frontend_context_factory": (0x139146, 0x139156),
    "register_emitter_factory": (0x2DFE38, 0x2DFE92),
    "register_backend_factory": (0x2DFEE7, 0x2DFEFC),
    "call_emitter_factory": (0x2F93EA, 0x2F9408),
    "emitter_vtable": (0x7686BF, 0x7686D4),
    "initialize_register_encodings": (0x2DB87C, 0x2DB887),
    "backend_vtable": (0x76CF10, 0x76CF2D),
    "encode_instruction": (0x768A20, 0x768A9C),
    "indexed_address_scale_lookup": (0x76A230, 0x76A25A),
    "emit_symbol_fixup": (0x769B9E, 0x769C23),
    "fixup_byte_stores": (0x76FB40, 0x76FBAB),
    "may_need_relaxation": (0x76FC50, 0x76FCC3),
    "fixup_needs_relaxation": (0x307190, 0x3071AD),
    "resolved_value_needs_relaxation": (0x76FCD0, 0x76FCDB),
    "relax_instruction": (0x76FCFB, 0x76FD40),
    "long_immediate_map": (LONG_IMMEDIATE_MAP, 0x87760D),
}
EMITTER_CODE = {
    "encoder_and_tables": (0x768700, 0x76D000),
    "binary_expression": (0x2BC170, 0x2BC24E),
    "get_fixup_info_and_dispatch": (0x307170, 0x3071AD),
    "conditional_compare_family": (0x30AA60, 0x30AAAE),
    "backend_and_tables": (0x76F860, 0x76FDF1),
    "check_stack_cookie": (0x3BAB10, 0x3BAB2E),
    "long_immediate_high_page": (0x877000, 0x877D30),
}
BACKEND_DATA = {
    "x86_fixup_catalog": (0x1D2B4A0, 0x1D2B578),
    "stack_cookie": (0x215BEC0, 0x215BEC8),
}
SHARED_PAGES = {
    "register_encodings": (REGISTER_ENCODINGS, REGISTER_ENCODINGS + 2 * 0x184),
    "sib_scale_encodings": (SIB_SCALE_ENCODINGS, SIB_SCALE_ENCODINGS + 9 * 4),
    "constant_expression": (0x2B8E60, 0x2B8F48),
    "long_immediate_low_page": (LONG_IMMEDIATE_MAP, 0x877000),
    "generic_fixup_catalog": (0x1902D30, 0x1902E20),
}

EMIT_DATA = DATA + 0x3000
ENCODER, BACKEND, REGISTER_INFO, OUTPUT, FIXUP_VECTOR, TARGET_VALUE, SYMBOL_RECORD = (
    EMIT_DATA + offset for offset in (0, 0x20, 0x40, 0xC0, 0xE0, 0x100, 0x140)
)
EMIT_CONTEXT, EXPRESSION_ARENA, OUTPUT_BYTES, FIXUPS = (
    EMIT_DATA + offset for offset in (0x300, 0x800, 0xC00, 0xD00)
)
MODE_FEATURES = {
    16: (1 << 63, 0),
    32: (0, 1),
    64: (0, 2),
}
FIXUP_TYPES = {
    6: ("FK_PCRel_1", 1),
    7: ("FK_PCRel_2", 2),
    8: ("FK_PCRel_4", 4),
    136: ("reloc_branch_4byte_pcrel", 4),
}


@dataclass(frozen=True, slots=True)
class BranchFixup:
    kind: int
    offset: int
    addend: int


def observe_sites(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    triple = image.get_string_at_rva(rip_target(instructions[0x13906E], 1)).decode("ascii")
    assert triple == "x86_64-pc-linux-gnu"
    for site, target in (
        (0x2DFE38, 0x768690), (0x2DFEE7, 0x76CDD0), (0x7686BF, ENCODER_VTABLE),
        (0x76CF1E, BACKEND_VTABLE), (0x2DB87C, REGISTER_ENCODINGS),
    ):
        assert instructions[site].mnemonic == "lea" and rip_target(instructions[site], 1) == target
    for site, mnemonic, operands in (
        (0x1390AC, "call", "0x2e4140"),
        (0x139151, "call", "0x2f8020"),
        (0x2DFE8B, "mov", "qword ptr [rax + 0x90], rbx"),
        (0x2DFEF8, "mov", "qword ptr [rax + 0x68], rcx"),
        (0x2F93F2, "mov", "rax, qword ptr [rdi + 0x90]"),
        (0x2F9406, "call", "rax"),
        (0x76A252, "mov", f"edi, dword ptr [r9 + rax*4 + {SIB_SCALE_ENCODINGS:#x}]"),
        (0x76FCD0, "movsx", "rax, r8b"),
        (0x76FD28, "call", "0x876ef0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    sib_scales = struct.unpack("<9i", read_rva(image, SIB_SCALE_ENCODINGS, 9 * 4))
    assert sib_scales == (-1, 0, 1, -1, 2, -1, -1, -1, 3)

    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    relocated = {e.rva for group in image.DIRECTORY_ENTRY_BASERELOC for e in group.entries if e.type == 10}
    sites = {}
    for role, (table, slot, rva) in METHODS.items():
        assert table + slot in relocated
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + rva
        sites[role] = dict(vtable=table, slot=slot, rva=rva)
    mapped = {
        role: dict(start_rva=start, end_rva=end, sha256=hashlib.sha256(read_rva(image, start, end-start)).hexdigest())
        for role, (start, end) in {**EMITTER_CODE, **BACKEND_DATA, **SHARED_PAGES}.items()
    }
    return dict(ranges=ranges, mapped=mapped, methods=sites, frontend_triple=triple)


def initialize_encoder(probe, image):
    probe.machine.mem_map(EMIT_DATA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    map_ranges(probe.machine, image, EMITTER_CODE.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    slots = [(table + slot, table + slot + 8) for table, slot, _ in METHODS.values()]
    map_ranges(probe.machine, image, (*BACKEND_DATA.values(), *slots), UC_PROT_READ, reuse_pages=True)
    for start, end in SHARED_PAGES.values():
        probe.machine.mem_write(start, read_rva(image, start, end - start))
    for table, slot, rva in METHODS.values():
        probe.put(table + slot, "Q", rva)
    probe.put(ENCODER, "QQQ", ENCODER_VTABLE, MC_INFO, EMIT_CONTEXT)
    probe.put(EMIT_CONTEXT + 0xC0, "Q", REGISTER_INFO)
    probe.put(REGISTER_INFO + 0x60, "Q", REGISTER_ENCODINGS)
    probe.put(BACKEND, "Q", BACKEND_VTABLE)
    probe.put(EXPRESSION, "B7xQQ", 2, STORE_LOCATION, SYMBOL_RECORD)
    probe.put(TARGET_VALUE, "QQQ", SYMBOL_RECORD, 0, 0)


class EmissionProbe(ShorteningProbe):
    def __init__(self, image):
        super().__init__(image)
        initialize_encoder(self, image)

    def invoke(self, method, receiver, registers=(), *, count=512):
        table, slot, _ = METHODS[method]
        actual_table, = self.get(receiver, "Q")
        assert actual_table == table
        start, = self.get(table + slot, "Q")
        return self.call(start, ((UC_X86_REG_RCX, receiver), *registers), count=count)

    def set_instruction(self, opcode, operands):
        self.put(INST, "IIQQII", opcode, 0, STORE_LOCATION, OPERANDS, len(operands), len(operands))
        for index, (kind, value) in enumerate(operands):
            self.put(OPERANDS + 16 * index, "B7xQ", kind, value & MASK64)

    def encode(self):
        self.put(EMIT_CONTEXT + 0xE8, "QQ", EXPRESSION_ARENA, EXPRESSION_ARENA + 0x200)
        self.put(OUTPUT, "QQQ", OUTPUT_BYTES, 0, 0x80)
        self.put(FIXUP_VECTOR, "QII", FIXUPS, 0, 4)
        self.put(RSP + 0x28, "Q", SUBTARGET)
        self.invoke("encode", ENCODER, (
            (UC_X86_REG_RDX, INST), (UC_X86_REG_R8, OUTPUT), (UC_X86_REG_R9, FIXUP_VECTOR),
        ), count=4096)
        data = self.output_bytes()
        length, = self.get(FIXUP_VECTOR + 8, "I")
        if not length:
            return data, None
        assert length == 1
        expression, offset, kind, location = self.get(FIXUPS, "QQI4xQ")
        if kind in (4, 0x84):
            assert expression == EXPRESSION and location == STORE_LOCATION
            assert self.get(expression, "B") == (2,)
            return data, BranchFixup(kind, offset, 0)
        expression_kind, operation, operator_location, left, right = self.get(expression, "B3xIQQQ")
        assert (expression_kind, operation & 0xFFFFFF, operator_location, left, location) == (
            0, 0, 0, EXPRESSION, STORE_LOCATION,
        )
        assert self.get(right, "B") == (1,)
        addend, = self.get(right + 0x10, "q")
        return data, BranchFixup(kind, offset, addend)

    def output_bytes(self):
        length, = self.get(OUTPUT + 8, "Q")
        return bytes(self.machine.mem_read(OUTPUT_BYTES, length))

    def may_relax(self):
        return bool(self.invoke("may_need_relaxation", BACKEND, ((UC_X86_REG_RDX, INST),)) & 0xFF)

    def needs_relaxation(self, value, resolved):
        self.put(RSP + 0x28, "q", value)
        return bool(self.invoke("fixup_needs_relaxation", BACKEND, (
            (UC_X86_REG_R8, FIXUPS), (UC_X86_REG_R9, int(resolved)),
        )) & 0xFF)

    def widen(self):
        self.invoke("relax_instruction", BACKEND, ((UC_X86_REG_RDX, INST), (UC_X86_REG_R8, SUBTARGET)))
        return self.opcode_name(self.get(INST, "I")[0])

    def apply_fixup(self, value):
        self.put(RSP + 0x28, "QqQ", OUTPUT, value, 1)
        self.invoke("apply_fixup", BACKEND, ((UC_X86_REG_R8, FIXUPS), (UC_X86_REG_R9, TARGET_VALUE)))
        return self.output_bytes()

    def fixup_type(self, kind):
        address = self.invoke("fixup_kind_info", BACKEND, ((UC_X86_REG_RDX, kind),))
        name, offset, bits, flags = self.get(address, "QIII")
        assert offset == 0 and flags == 1
        text = self.image.get_string_at_rva(name - self.image.OPTIONAL_HEADER.ImageBase)
        return text.decode("ascii"), bits // 8


def compare_index_encodings(probe):
    observed = {}

    def check_compare(immediate):
        probe.check_index_shortening(immediate)
        register, = probe.get(OPERANDS + 8, "I")
        raw = read_rva(probe.image, REGISTER_ENCODINGS + register * 2, 2)
        encoding, = struct.unpack("<H", raw)
        assert encoding in (10, 11)
        width = 1 if -128 <= immediate <= 127 else 4
        prefix = bytes((0x49, 0x83 if width == 1 else 0x81, 0xF8 | (encoding & 7)))
        expected = prefix + immediate.to_bytes(width, "little", signed=True)
        assert probe.encode() == (expected, None)
        observed[f"r{encoding}={immediate}"] = expected.hex()

    values = (-(1 << 31), -129, -128, -1, 0, 127, 128, (1 << 31) - 1)
    for register, immediate in product((0x79, 0x7A), values):
        assert probe.index_guard(register, immediate, 0, check_shortening=check_compare)
        assert probe.encode() == (b"\x74\0", BranchFixup(6, 1, -1))
    return observed


def compare_branches(probe):
    samples = {}
    counts = {}
    start = 0x2000
    displacements = (-1024, -129, -128, -1, 0, 1, 127, 128, 255, 1024)
    branches = ((0x797, 4, "je"), (0x797, 5, "jne"), (0x7AB, None, "jmp"))
    for mode, features in MODE_FEATURES.items():
        decoder = capstone.Cs(capstone.CS_ARCH_X86, {16: capstone.CS_MODE_16, 32: capstone.CS_MODE_32, 64: capstone.CS_MODE_64}[mode])
        probe.put(SUBTARGET + 0xE0, "QQ", *features)
        counts[mode] = dict(short=0, widened=0, unresolved=0)
        for (opcode, condition, mnemonic), delta in product(branches, (*displacements, None)):
            operands = ((SYMBOL, EXPRESSION),)
            if condition is not None:
                operands += ((IMMEDIATE, condition),)
            probe.set_instruction(opcode, operands)
            assert probe.may_relax()
            short_data, fixup = probe.encode()
            short_byte = 0xEB if condition is None else 0x70 + condition
            assert (short_data, fixup) == (bytes((short_byte, 0)), BranchFixup(6, 1, -1))
            resolved = delta is not None
            short_displacement = delta if resolved else 0
            widen = fixup_needs_relaxation(short_displacement, resolved)
            assert probe.needs_relaxation(short_displacement, resolved) == widen
            if widen:
                assert probe.widen() == widened_branch(probe.opcode_name(opcode), mode_bits=mode)
                assert not probe.may_relax()
                data, fixup = probe.encode()
                prefix = b"\xe9" if condition is None else bytes((0x0F, 0x80 + condition))
                width = 2 if mode == 16 else 4
                kind = {16: 7, 32: 8, 64: 136}[mode]
                assert data == prefix + bytes(width)
                assert fixup == BranchFixup(kind, len(prefix), -width)
            else:
                data, width = short_data, 1
            if not resolved:
                counts[mode]["unresolved"] += 1
                continue
            target = start + len(short_data) + delta
            field_address = start + fixup.offset
            value = target + fixup.addend - field_address
            assert value == pc_relative_displacement(target, field_address, width)
            fixed = probe.apply_fixup(value)
            assert fixed == data[:fixup.offset] + value.to_bytes(width, "little", signed=True)
            decoded, = decoder.disasm(fixed, start)
            assert (decoded.mnemonic, int(decoded.op_str, 16), decoded.size) == (mnemonic, target, len(fixed))
            counts[mode]["widened" if widen else "short"] += 1
            if mode == 64 and condition == 4 and delta in (-129, -128, 127, 128):
                samples[str(delta)] = dict(bytes=fixed.hex(), applied_displacement=value, fixup_kind=fixup.kind)
    return dict(cases=counts, conditional_boundary_examples=samples)


def compare_immediate_relaxation(probe):
    long_forms = {}
    for opcode in range(OPCODE_COUNT):
        wider = probe.call(LONG_IMMEDIATE_MAP, ((UC_X86_REG_RCX, opcode),))
        if wider != opcode:
            long_forms[probe.opcode_name(opcode)] = probe.opcode_name(wider)
    assert long_forms == {short: regular for regular, short in probe.immediate_opcodes().items()}

    probe.put(SUBTARGET + 0xE0, "QQ", *MODE_FEATURES[64])
    for opcode, narrowed_name, trailing in ((0x4FD, "CMP64ri8", ()), (0x46F, "CCMP64ri8", ((IMMEDIATE, 0), (IMMEDIATE, 4)))):
        assert probe.opcode_name(opcode) == narrowed_name
        for operand in ((IMMEDIATE, 17), (SYMBOL, EXPRESSION)):
            probe.set_instruction(opcode, ((REGISTER, 0x79), operand) + trailing)
            assert probe.may_relax() == (operand[0] == SYMBOL)
            if operand[0] == SYMBOL:
                assert probe.widen() == long_forms[narrowed_name]
    return dict(opcode_count=OPCODE_COUNT, mapped=len(long_forms), matches_inverse_shortening_map=True, operand_cases=4)


def compare_conditional_compare_shortening(probe):
    assert probe.opcode_name(0x46E) == "CCMP64ri32"
    assert probe.opcode_name(0x46F) == "CCMP64ri8"
    results = {}
    for immediate in (-129, -128, 127, 128, 4096):
        operands = ((REGISTER, 0x79), (IMMEDIATE, immediate), (IMMEDIATE, 0), (IMMEDIATE, 4))
        probe.set_instruction(0x46E, operands)
        wide, fixup = probe.encode()
        assert fixup is None and wide == bytes.fromhex("62d4840481fa") + immediate.to_bytes(4, "little", signed=True)
        assert probe.shorten(0x46E, operands) == ("CCMP64ri8", 0, operands)
        short, fixup = probe.encode()
        assert fixup is None and short == bytes.fromhex("62d4840483fa") + bytes((immediate & 0xFF,))
        assert not probe.may_relax()
        results[str(immediate)] = dict(
            before=wide.hex(), after=short.hex(), emitted_immediate=int.from_bytes(short[-1:], "little", signed=True),
        )
    return results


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
    probe = EmissionProbe(image)
    types = {kind: probe.fixup_type(kind) for kind in FIXUP_TYPES}
    assert types == FIXUP_TYPES
    result = dict(
        sha256=digest, **sites, fixup_types=types, index_compare_encodings=compare_index_encodings(probe),
        branch_encoding=compare_branches(probe), immediate_relaxation=compare_immediate_relaxation(probe),
        conditional_compare_shortening=compare_conditional_compare_shortening(probe),
    )
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
