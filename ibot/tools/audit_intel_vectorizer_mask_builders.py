"""Compare Intel's two x86 mask builders with their reconstruction and execute the encoded results."""

import argparse
import ctypes
import hashlib
from itertools import product
import json
from pathlib import Path
import platform
from random import Random
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from ibot.reference.vector_masks import complement_mask, join_masks
from .audit_intel_icp_index_vector import IndexVectorProbe, REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, VTABLE, map_ranges


COMPLEMENT, JOIN = 0x3A69E0, 0x3A6C50
SLOTS = {COMPLEMENT: 0x288, JOIN: 0x298}
RANGES = {
    "route_unary_and_binary_plan_opcodes": (0x83EE7E, 0x83EED5),
    "supply_256_bits_to_the_complement_builder": (0x83F33A, 0x83F38B),
    "supply_256_bits_to_the_join_builder": (0x83F565, 0x83F5D7),
    "build_the_x86_complement": (COMPLEMENT, 0x3A6B70),
    "build_the_x86_join": (JOIN, 0x3A6D23),
}
WIDTHS = (0, 64, 128, 255, 256, 257, 512, 0x100000100)


class MaskBuilder(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        code = (RANGES["build_the_x86_complement"], RANGES["build_the_x86_join"], (0x2E37B0, 0x2E3830))
        map_ranges(self.machine, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for target, offset in SLOTS.items():
            assert image.get_qword_at_rva(VTABLE + offset) == image.OPTIONAL_HEADER.ImageBase + target
            self.put(VTABLE + offset, "Q", target)

    def check(self, width, capacity, registers):
        self.heap_cursor, self.allocations = self.heap_base, {}
        vec = self.reserve(24)
        if capacity:
            data = self.reserve(32 * capacity)
            self.put(vec, "3Q", data, data, data + 32 * capacity)
        complement, source, temporary, result = registers
        expected = ()
        for address, rule, reg_args in ((COMPLEMENT, complement_mask, (complement, source, temporary)),
                                        (JOIN, join_masks, (result, source, complement))):
            target, = self.get(self.get(BUILDER, "Q")[0] + SLOTS[address], "Q")
            assert target == address
            dst, first, second = reg_args
            self.put(self.stack_pointer + 0x28, "2Q", second, width)
            self.call(target, ((x86.UC_X86_REG_RCX, BUILDER), (x86.UC_X86_REG_RDX, vec),
                               (x86.UC_X86_REG_R8, dst), (x86.UC_X86_REG_R9, first)), count=20_000)
            begin, end, limit = self.get(vec, "3Q")
            expected += rule(width, *reg_args)
            assert begin <= end <= limit and end - begin == 32 * len(expected)
            actual = []
            for row in range(begin, end, 32):
                opcode, flags, location, operands = self.instruction(row)
                assert flags == location == 0 and all(kind == REGISTER for kind, _ in operands)
                actual.append((opcode, tuple(v for _, v in operands)))
            assert tuple(actual) == expected
        return actual


def encode(rows, encoder, opcodes, names):
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    dis.detail = True
    result = []
    mnemonics = {"VPCMPEQDYrr": "vpcmpeqd", "VXORPDYrr": "vxorpd", "VORPDYrr": "vorpd"}
    for opcode, ids in rows:
        encoder.set_instruction(opcodes[opcode], [(REGISTER, n) for n in ids])
        code, fixup = encoder.encode()
        assert fixup is None
        insn, = dis.disasm(code, 0)
        operands = [insn.reg_name(v.reg).upper() for v in insn.operands]
        assert insn.size == len(code) and insn.mnemonic == mnemonics[opcode] and operands == [names[n] for n in ids]
        result.append(code.hex())
    return result


def check_host(cases):
    if platform.machine() != "x86_64" or "avx2" not in Path("/proc/cpuinfo").read_text().split():
        raise RuntimeError("The mask instruction execution check requires an x86-64 Linux AVX2 host")
    operations = ("complement", "join", "composed")
    assembly = [".text"]
    for i, case in enumerate(cases):
        neg, source, temp, dest = [r.lower() for r in case["registers"]]
        encoded = [bytes.fromhex(s) for s in case["encoded"]]
        for name, body in zip(operations, (encoded[:2], encoded[2:], encoded), strict=True):
            fn = f"{name}_{i}"
            assembly.extend((f".globl {fn}", f"{fn}:", f"vmovdqu (%rdi), %{source}",
                             f"vmovdqu (%rsi), %{neg if name == 'join' else temp}", "stmxcsr 64(%rdx)"))
            for code in body:
                assembly.append(".byte " + ",".join(str(b) for b in code))
            assembly.append(f"vmovdqu %{neg if name == 'complement' else dest}, (%rdx)")
            if name != "join":
                assembly.append(f"vmovdqu %{temp}, 32(%rdx)")
            assembly.extend(("stmxcsr 68(%rdx)", "vzeroupper", "ret"))
    assembly.append('.section .note.GNU-stack,"",@progbits')
    ones = (1 << 256) - 1
    rng = Random(519)
    pairs = [(0, ones), (ones, 0), (ones // 3, 2 * (ones // 3))]
    pairs.extend((1 << bit, ones ^ (1 << bit)) for bit in range(256))
    pairs.extend((rng.getrandbits(256), rng.getrandbits(256)) for _ in range(64))
    counts = dict.fromkeys(operations, 0)
    with TemporaryDirectory() as directory:
        work = Path(directory)
        (work / "masks.S").write_text("\n".join(assembly) + "\n")
        subprocess.run(["cc", "-shared", "-fPIC", "-o", "masks.so", "masks.S"], cwd=work, check=True)
        dll = ctypes.CDLL(str(work / "masks.so"))
        output = ctypes.create_string_buffer(72)
        for i in range(len(cases)):
            for name in operations:
                run = getattr(dll, f"{name}_{i}")
                run.argtypes, run.restype = [ctypes.c_void_p] * 3, None
                for a, b in pairs:
                    run(a.to_bytes(32, "little"), b.to_bytes(32, "little"), output)
                    expected = {"complement": ones ^ a, "join": a | b, "composed": ones}[name]
                    assert int.from_bytes(output.raw[:32], "little") == expected
                    if name != "join":
                        assert output.raw[32:64] == bytes([255]) * 32
                    assert output.raw[64:68] == output.raw[68:72]
                    counts[name] += 1
    return dict(input_pairs=len(pairs), comparisons=counts, checked_mxcsr=True)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, mnemonic, operand in ((0x83EE95, "je", "0x83f541"), (0x83EECF, "je", "0x83f2b0"),
                                    (0x83F345, "mov", "qword ptr [rsp + 0x28], 0x100"),
                                    (0x83F385, "call", "qword ptr [rax + 0x288]"),
                                    (0x83F575, "mov", "qword ptr [rsp + 0x28], 0x100"),
                                    (0x83F5C1, "mov", "r10, qword ptr [rax + 0x298]"), (0x83F5D4, "call", "r10")):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operand)
    builder, encoder = MaskBuilder(image), EmissionProbe(image)
    names, _, _ = decode_aliases(image)
    opcodes = {encoder.opcode_name(i): i for i in range(OPCODE_COUNT)}
    ids = [names.index(f"YMM{i}") for i in range(16)]
    assignments = []
    for i in range(16):
        neg, src, temp, dst = (ids[(i + d) % 16] for d in (5, 1, 9, 12))
        assignments.append((neg, src, temp, (neg, src, dst)[i % 3]))
    # Vectorizer temporaries use the same 16-bit register fields before physical assignment.
    virtual = (401, 405, 409, 413)
    cases, calls, empty = [], 0, 0
    for registers in [*assignments, virtual]:
        for width, capacity in product(WIDTHS, (0, 1, 3)):
            rows = builder.check(width, capacity, registers)
            calls += 2
            empty += 2 * (not rows)
            if width == 256 and capacity == 0 and registers != virtual:
                cases.append(dict(registers=[names[n] for n in registers], encoded=encode(rows, encoder, opcodes, names)))
    assert len(cases) == 16
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, mask_recipe_methods={70: hex(COMPLEMENT), 29: hex(JOIN)},
                widths=WIDTHS, builder_calls=calls, calls_emitting_zero_rows=empty, checked_physical_assignments=cases,
                lifted_register_assignment=virtual, hardware=check_host(cases))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
