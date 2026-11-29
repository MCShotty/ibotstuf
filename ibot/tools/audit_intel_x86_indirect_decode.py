"""Verify native x86 decoding of register and memory indirect calls and jumps."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile

from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_native_decode import MemoryAddress, NativeX86Decoder, REG64


RANGES = {"store_memory_operand_and_registers": (0x12BB72, 0x12BBDA)}
MODRM_EXTENSION = {"call": 0x10, "jmp": 0x20}
KINDS = {"call": (4, 79), "jmp": (12, 386)}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(code[0x12BB81], 1) == 0x1ECB780
    for site, operands in ((0x12BB79, "qword ptr [rcx + 8], 6"), (0x12BB8F, "qword ptr [rcx + 0x10], rax"),
                          (0x12BB97, "qword ptr [rcx + 0x18], rax"), (0x12BBA2, "qword ptr [rcx + 0x20], rax"),
                          (0x12BBA6, "dword ptr [rcx + 0x28], edi"), (0x12BBAD, "dword ptr [rcx + 0x2c], eax"),
                          (0x12BBD3, "dword ptr [rcx + 0x4c], eax")):
        assert code[site].op_str == operands, hex(site)
    return ranges


def encodings():
    for operation, register in product(MODRM_EXTENSION, range(16)):
        rex = b"\x41" if register >= 8 else b""
        yield operation, "register", rex + bytes((0xFF, 0xC0 | MODRM_EXTENSION[operation] | (register & 7)))
    for operation, base, displacement, override in product(MODRM_EXTENSION, range(16), (-128, 0, 127), (False, True)):
        prefix = (b"\x67" if override else b"") + (b"\x41" if base >= 8 else b"")
        low = base & 7
        modrm = bytes((0xFF, 0x40 | MODRM_EXTENSION[operation] | low))
        sib = b"\x24" if low == 4 else b""
        yield operation, "base_displacement", prefix + modrm + sib + struct.pack("<b", displacement)
    for operation, base, index, scale, segment in product(MODRM_EXTENSION, (3, 12), (1, 2, 9, 12), range(4), (0x64, 0x65)):
        rex = 0x40 | ((index >> 3) << 1) | (base >> 3)
        prefix = bytes((segment, rex, 0xFF, 0x44 | MODRM_EXTENSION[operation]))
        sib = (scale << 6) | ((index & 7) << 3) | (base & 7)
        yield operation, "segmented_index", prefix + bytes((sib, 0xF0))
    for operation, override, displacement in product(MODRM_EXTENSION, (False, True), (-0x1234, 0, 0x1234)):
        prefix = b"\x67" if override else b""
        yield operation, "instruction_pointer", prefix + bytes((0xFF, 5 | MODRM_EXTENSION[operation])) + struct.pack("<i", displacement)
    for operation, index in product(MODRM_EXTENSION, (0, 1, 4, 9)):
        prefix = b"\x42" if index >= 8 else b""
        sib = 0x80 | ((index & 7) << 3) | 5
        yield operation, "without_base", prefix + bytes((0xFF, 4 | MODRM_EXTENSION[operation], sib)) + struct.pack("<i", 0x1234)


def compare(image):
    native = NativeX86Decoder(image)
    capstone_decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    capstone_decoder.detail = True
    totals, witnesses, digest = Counter(), {}, hashlib.sha256()
    for (operation, case, code), base in product(encodings(), BASES):
        origin = base + 0x1000
        native.load(code)
        status, decoded = native.decode(0, len(code), origin)
        assert status == 0 and decoded is not None, code.hex()
        expected, = capstone_decoder.disasm(code, origin)
        assert expected.mnemonic == operation and expected.size == decoded.size == len(code)
        assert decoded.address == origin and decoded.target is None and (decoded.kind, decoded.opcode) == KINDS[operation]
        reference, = expected.operands
        tag, operand, width = decoded.operands[0]
        assert len(decoded.operands) == 1 and width == 64
        if case == "register":
            assert reference.type == capstone.CS_OP_REG and tag == 2
            assert REG64[operand] == expected.reg_name(reference.reg)
        else:
            assert reference.type == capstone.CS_OP_MEM and tag == 6
            mem = reference.mem
            index = expected.reg_name(mem.index)
            if index in ("eiz", "riz"):
                index = None
            target = MemoryAddress(expected.reg_name(mem.segment), expected.reg_name(mem.base), index,
                                   mem.scale if index else 0, mem.disp)
            assert operand == target, (code.hex(), expected.op_str, operand, target)
        totals[operation] += 1
        totals[case] += 1
        digest.update(repr(decoded).encode("ascii"))
        witnesses.setdefault(f"{operation}_{case}", dict(code=code.hex(), decoded=decoded))
    for encoded in ("ff", "41ff", "ff5424", "ff14cd34", "67ff1534"):
        data = bytes.fromhex(encoded)
        native.load(data)
        assert native.decode(0, len(data), 0x1000) == (1, None)
        totals["truncations"] += 1
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["x86-native-decode.json"],
                  fixtures=["bounded generated indirect call and jump instructions",
                            "comparison against Capstone operand fields with EIZ and RIZ treated as absent indices"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
