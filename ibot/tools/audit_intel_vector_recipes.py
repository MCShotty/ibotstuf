"""Compare Intel's re-vectorization recipes with decoded instructions and bytes."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_MEM, X86_OP_REG
import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ

from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_target_vector import HELPERS as TARGET_HELPERS
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_vector_widening import VectorWideningProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import VTABLE, map_ranges


SPLIT_TABLE = (0x1B6F9F0, 0x1B6FEC4)
FIRST_DEF = 0x3A2ED0
RANGES = {
    "adjust_shuffle_selectors": (0x3A81EF, 0x3A823B),
    "double_displacement_and_select_memory_recipe": (0x3A8B02, 0x3A8BE1),
    "make_split_memory_recipe": (0x3A8BE1, 0x3A8DB7),
    "adjust_two_compare_immediates": (0x3A8E7E, 0x3A8EAE),
    "copy_instruction_and_append": TARGET_HELPERS["copy_instruction_into_vector"],
    "copy_instruction_and_erase_vector_entry": (0x3991E0, 0x399361),
    "first_explicit_def": (FIRST_DEF, 0x3A2F0D),
    "append_operand": TARGET_HELPERS["append_operand"],
}
SPLIT_REGISTER = 0xE7


def observe(path, image):
    instructions, spans = observe_instruction_ranges(path, image, RANGES)
    assert struct.unpack("<Q", read_rva(image, VTABLE + 0x738, 8))[0] == image.OPTIONAL_HEADER.ImageBase + FIRST_DEF
    assert tuple(rip_target(instructions[site], 1) for site in (0x3A8B94, 0x3A8B9B)) == SPLIT_TABLE
    for site, mnemonic, operands in (
        (0x3A8B02, "movsxd", "rax, dword ptr [rcx + r15*8 + 8]"),
        (0x3A8B0E, "add", "rax, rax"),
        (0x3A8B7B, "imul", "eax, dword ptr [rcx + r8 + 8]"),
        (0x3A8B81, "cmp", "eax, edx"),
        (0x3A8B89, "cmp", "r12, rdx"),
        (0x3A8C23, "mov", "dword ptr [rax + 8], 0xe7"),
        (0x3A8E8E, "add", "rax, rax"),
        (0x3A8EA7, "add", "rax, rax"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    table = read_rva(image, SPLIT_TABLE[0], SPLIT_TABLE[1] - SPLIT_TABLE[0])
    return dict(ranges=spans, split_table=dict(start=SPLIT_TABLE[0], end=SPLIT_TABLE[1],
                                              sha256=hashlib.sha256(table).hexdigest()),
                fixtures=["decoded x86 instructions, including an opaque symbol reference",
                          "register widths and native instruction allocation", "x86 encoder and disassembler"])


def signed_value(value, bits):
    sign = 1 << (bits - 1)
    return (value + sign) % (sign << 1) - sign


class RecipeProbe(VectorWideningProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image,
                   tuple(RANGES[name] for name in ("copy_instruction_and_append",
                                                   "copy_instruction_and_erase_vector_entry",
                                                   "first_explicit_def", "append_operand")),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (SPLIT_TABLE,), UC_PROT_READ, reuse_pages=True)
        self.put(VTABLE + 0x738, "Q", FIRST_DEF)
        self.encoder = EmissionProbe(image)
        self.decoder = Cs(CS_ARCH_X86, CS_MODE_64)
        self.decoder.detail = True

    def register(self, name):
        return REGISTER, self.registers.index(name)

    def memory(self, scale, displacement, *, kind=IMMEDIATE):
        return self.register("RAX"), (IMMEDIATE, scale), self.register("RCX"), (kind, displacement), (REGISTER, 0)

    def emit(self, row):
        self.encoder.set_instruction(self.opcodes[row.opcode], row.operands)
        data, fixup = self.encoder.encode()
        assert fixup is None, row
        decoded, = self.decoder.disasm(data, 0)
        assert decoded.size == len(data)
        return decoded, data.hex()


def compare_memory(probe):
    forms = (
        ("VADDPSrm", "VADDPSYrm", None, "vaddps", 16, 2, ("xmm0", "xmm1")),
        ("VADDPSYrm", "VADDPSZrm", "VADDPSZ256rm", "vaddps", 32, 2, ("ymm0", "ymm1")),
        ("VPADDDYrm", "VPADDDZrm", "VPADDDZ256rm", "vpaddd", 32, 2, ("ymm0", "ymm1")),
        ("VMOVUPSYrm", "VMOVUPSZrm", "VMOVUPSZ256rm", "vmovups", 32, 1, ("ymm0",)),
        ("VMOVUPSmr", "VMOVUPSYmr", None, "vmovups", 16, 0, ("xmm2",)),
        ("VMOVUPSYmr", "VMOVUPSZmr", None, "vmovups", 32, 0, ("ymm2",)),
    )
    totals, samples = Counter(), {}
    temporary = probe.register("YMM16")
    assert temporary == (REGISTER, SPLIT_REGISTER)
    for narrow, wide, split, mnemonic, width, memory_start, registers in forms:
        operands = tuple(probe.register(name.upper()) for name in registers)
        strides = (0, 4, 8, 16, 32, 64, -width, (1 << 32) + width)
        for scale, displacement, stride in product((1, 2, 4, 8), (-72, 0, 15), strides):
            memory = probe.memory(scale, displacement)
            original = Row(narrow, 0x4300, (*operands[:memory_start], *memory, *operands[memory_start:]), 0x40)
            offset_index = memory_start + 3
            doubled = 2 * displacement
            doubled_operands = (*original.operands[:offset_index], (IMMEDIATE, doubled), *original.operands[offset_index + 1:])
            updated = original._replace(opcode=wide, operands=doubled_operands)
            expected = ()
            names = registers
            if not stride:
                kind = "zero_stride"
            elif not memory_start or stride == width or ((stride * scale) & 0xFFFFFFFF) == width:
                kind = "wide"
                expected = (updated,)
                wider_prefix = "ymm" if width == 16 else "zmm"
                names = tuple(f"{wider_prefix}{name[3:]}" for name in registers)
            elif split is None:
                kind = "missing_split_opcode"
            else:
                kind = "split"
                updated = updated._replace(opcode=narrow)
                upper = (temporary, *doubled_operands[1:offset_index], (IMMEDIATE, doubled + stride),
                         *doubled_operands[offset_index + 1:])
                insert = (operands[0], operands[0], temporary, (IMMEDIATE, 1))
                expected = updated, original._replace(opcode=split, operands=upper), original._replace(
                    opcode="VINSERTI32x8Zrr", operands=insert)
            rows, mutation = probe.rewrite_one(original, False, stride)
            assert (rows, mutation) == (expected, updated), (original, stride, rows, mutation)
            totals.update(cases=1, emitted=len(rows))
            totals[kind] += 1
            emitted = []
            for index, row in enumerate(rows):
                decoded, raw = probe.emit(row)
                decoded_registers = tuple(decoded.reg_name(op.reg) for op in decoded.operands if op.type == X86_OP_REG)
                if index == 2:
                    assert (decoded.mnemonic, decoded_registers, decoded.operands[-1].imm) == (
                        "vinserti32x8", (f"zmm{registers[0][3:]}", f"zmm{registers[0][3:]}", "ymm16"), 1)
                else:
                    memory_operand, = (op for op in decoded.operands if op.type == X86_OP_MEM)
                    address = memory_operand.mem
                    assert (decoded.mnemonic, decoded_registers) == (mnemonic, names if not index else ("ymm16", *names[1:]))
                    assert (decoded.reg_name(address.base), decoded.reg_name(address.index), address.scale) == (
                        "rax", "rcx", scale), (row, decoded.op_str)
                    assert memory_operand.size == (width * 2 if kind == "wide" else width)
                    assert address.disp == signed_value(doubled + (stride if index else 0), 32)
                emitted.append((decoded.mnemonic, decoded.op_str, raw))
            if narrow == "VADDPSYrm" and scale == 2 and displacement == -72 and stride in (0, 8, 16, 32):
                samples[f"stride_{stride}"] = dict(result=kind, mutated_opcode=mutation.opcode, emitted=emitted)

    operands = probe.register("YMM0"), probe.register("YMM1")
    source = Row("VADDPSYrm", 0x4300, (*operands, *probe.memory(1, EXPRESSION, kind=SYMBOL)), 0x40)
    for stride in (0, 8, 32):
        expected = source._replace(opcode="VADDPSZrm")
        assert probe.rewrite_one(source, False, stride) == ((expected,), expected)
        totals.update(cases=1, symbol_preserved=1)

    displacements = []
    for value in (-(1 << 31), -(1 << 30) - 1, -(1 << 30), (1 << 30) - 1, 1 << 30, (1 << 31) - 1):
        source = source._replace(operands=(*operands, *probe.memory(1, value)))
        expected = source._replace(opcode="VADDPSZrm", operands=(*operands, *probe.memory(1, value * 2)))
        rows, mutation = probe.rewrite_one(source, False, 32)
        assert (rows, mutation) == ((expected,), expected)
        decoded, raw = probe.emit(rows[0])
        observed = decoded.operands[-1].mem.disp
        assert observed == signed_value(value * 2, 32)
        totals.update(cases=1, emitted=1, displacement_boundary=1, wrapped_displacements=observed != value * 2)
        displacements.append(dict(source=value, rewritten=value * 2, decoded=observed, bytes=raw))
    return dict(totals=dict(totals), indexed_memory_examples=samples, displacement_boundaries=displacements)


def compare_other_recipes(probe):
    totals, shuffle_examples, compare_examples = Counter(), [], []
    for source, target, mnemonic, prefix, alias in (
        ("VADDPSrr", "VADDPSYrr", "vaddps", "XMM", "ymm"),
        ("VADDPSYrr", "VADDPSZrr", "vaddps", "YMM", "zmm"),
        ("VPADDDrr", "VPADDDYrr", "vpaddd", "XMM", "ymm"),
        ("VPADDDYrr", "VPADDDZrr", "vpaddd", "YMM", "zmm"),
    ):
        for indices in ((0, 1, 2), (7, 8, 15), (15, 7, 0)):
            row = Row(source, 0x4400, tuple(probe.register(f"{prefix}{index}") for index in indices), 0x40)
            expected = row._replace(opcode=target)
            assert probe.rewrite_one(row, False) == ((expected,), expected)
            decoded, _ = probe.emit(expected)
            assert decoded.mnemonic == mnemonic
            assert tuple(decoded.reg_name(op.reg) for op in decoded.operands) == tuple(f"{alias}{i}" for i in indices)
            totals.update(register_cases=1, emitted=1)

    for opcode, register, special, replacement in (
        ("VINSERTI128rr", "XMM2", 1, 0x88),
        ("VPERM2I128rr", "YMM2", 0x31, 0xDD),
    ):
        operands = tuple(probe.register(name) for name in ("YMM0", "YMM1", register))
        for selector in range(256):
            source = Row(opcode, 0x4400, (*operands, (IMMEDIATE, selector)), 0x40)
            value = replacement if selector == special else selector
            expected = source._replace(opcode="VSHUFI32X4Zrri", operands=(*operands, (IMMEDIATE, value)))
            assert probe.rewrite_one(source, False) == ((expected,), expected)
            decoded, raw = probe.emit(expected)
            assert decoded.mnemonic == "vshufi32x4" and decoded.operands[-1].imm == value
            assert tuple(decoded.reg_name(op.reg) for op in decoded.operands[:3]) == ("zmm0", "zmm1", "zmm2")
            totals.update(shuffle_cases=1, emitted=1, changed_selectors=selector != value)
            if selector in (0, special):
                shuffle_examples.append(dict(source=opcode, selector=selector, rewritten=value, bytes=raw))

    for opcode, mnemonic, operands, doubles in (
        ("CMP32ri8", "cmp", (probe.register("EAX"),), True),
        ("CMP32mi8", "cmp", probe.memory(4, -72), True),
        ("CMP64ri8", "cmp", (probe.register("RAX"),), False),
        ("TEST64ri32", "test", (probe.register("RAX"),), False),
    ):
        for value in range(-128, 128) if doubles else (-128, -65, -1, 0, 1, 64, 127):
            source = Row(opcode, 0x4400, (*operands, (IMMEDIATE, value)), 0x40)
            immediate = value * 2 if doubles else value
            expected = source._replace(operands=(*operands, (IMMEDIATE, immediate)))
            assert probe.rewrite_one(source, False) == ((expected,), expected)
            decoded, raw = probe.emit(expected)
            emitted = signed_value(immediate, 8) if doubles else value
            assert decoded.mnemonic == mnemonic and decoded.operands[-1].imm == emitted
            totals.update(compare_and_test_cases=1, emitted=1, wrapped_immediates=immediate != emitted)
            if value in (63, 64) and doubles:
                compare_examples.append(dict(source=opcode, immediate=value, rewritten=immediate, decoded=emitted, bytes=raw))

    branch = Row("JCC_1", 0x4400, ((SYMBOL, EXPRESSION), (IMMEDIATE, 4)), 0x40)
    assert probe.rewrite_one(branch, False) == ((branch,), branch)
    for row in (Row("NOOP", 0x4400), Row("SUB64ri8", 0x4400, (probe.register("RAX"),) * 2 + ((IMMEDIATE, 64),), 0x40)):
        assert probe.rewrite_one(row, False) == ((), row)
    totals.update(symbolic_branches_preserved=1, absent_opcodes_preserved=2)
    return dict(totals=dict(totals), shuffle_examples=shuffle_examples, compare_examples=compare_examples)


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
    result = dict(sha256=digest, **observe(args.dll, image))
    probe = RecipeProbe(image)
    table = read_rva(image, SPLIT_TABLE[0], SPLIT_TABLE[1] - SPLIT_TABLE[0])
    pairs = tuple(struct.iter_unpack("<2H", table))
    assert len(pairs) == len({wide for _, wide in pairs}) == 309
    result["split_table"]["pairs"] = [(probe.opcode_name(narrow), probe.opcode_name(wide)) for narrow, wide in pairs]
    result["memory_recipes"] = compare_memory(probe)
    result["other_recipes"] = compare_other_recipes(probe)
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
