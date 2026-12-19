"""Replay the register read masks and normalized inputs used by Intel's chain analysis."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8

from ibot.reference.false_dependencies import REPEAT_PREFIX, ZEROING_XOR_OPCODES, false_dependency_register_reads
from ibot.reference.x86_shortening import Instruction
from .audit_intel_false_dep_recovery import superregisters
from .audit_intel_false_dep_recovery_scan import RANGES as SCAN_RANGES, RecoveryScanProbe
from .audit_intel_false_dep_scalar_merge import MRI
from .audit_intel_icp_index_handoff import RANGES as HANDOFF_RANGES
from .audit_intel_icp_index_vector import HEAP, IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_live_transfer import REGISTER_COUNT, RANGES as MASK_RANGES, WORD_COUNT, words
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, DESCRIPTORS, IMPLICIT_REGISTER_DATA, MC_INFO, OPCODE_COUNT, VTABLE, map_ranges


READS, NORMALIZE = 0x36C660, 0x36C330
ARENA = 0x55A0000
CONTEXT, INPUT, OPERANDS, MASK, REGISTER_SET, INPUT_WORDS = (
    ARENA + offset for offset in (0, 0x400, 0x440, 0x560, 0x600, 0x640)
)
RANGES = {
    "collect_chain_register_reads": (READS, 0x36CA14),
    "exact_repeat_prefix": (0x39E150, 0x39E158),
    "add_repeat_counter": (0x3A0190, 0x3A01BA),
    "same_register_xor": MASK_RANGES["copy_pseudo"],
    "union_register_mask": MASK_RANGES["union_bits"],
    "compare_bytes": HANDOFF_RANGES["compare_string_bytes"],
    "normalize_register_reads": SCAN_RANGES["normalize_mask"],
    "collect_chain_inputs": (0x37578A, 0x37579F),
    "collect_later_chain_inputs": (0x3765B3, 0x3765C8),
}
METHODS = ((0x3C0, 0x39E150), (0x468, 0x39E4D0), (0x658, 0x3A0190))


class ReadFixture(NamedTuple):
    opcode: str
    operands: tuple[tuple[int, int], ...]
    definitions: int = 0
    implicit: tuple[str, ...] = ()
    prefix_or_cfi: bool = False


def observe(path, image, probe):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for slot, target in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == base + target
    assert instructions[0x39E150].operands[1].imm == REPEAT_PREFIX
    first = instructions[0x39E4D2].operands[1].imm
    stride = instructions[0x39E4DA].operands[1].imm
    assert stride == instructions[0x39E4DF].operands[1].imm
    assert frozenset(probe.opcode_name(first + n * stride) for n in range(3)) == ZEROING_XOR_OPCODES
    repeat_register = instructions[0x3A019C].operands[1].imm
    assert probe.names[repeat_register] == "RCX"
    for site, mnemonic, operands in (
        (0x36C6A0, "call", "qword ptr [rax + 0x3b8]"), (0x36C6B8, "call", "qword ptr [rax + 0x8f8]"),
        (0x36C6DA, "call", "qword ptr [rax + 0x3c0]"), (0x36C6EE, "call", "qword ptr [rax + 0x658]"),
        (0x36C722, "lea", "r14, [rdx + rcx*2]"), (0x36C85F, "call", "qword ptr [rax + 0x468]"),
        (0x36C867, "jne", "0x36c9e7"), (0x36C8BA, "movzx", "esi, byte ptr [rcx + 4]"),
        (0x36C3F4, "je", "0x36c480"), (0x37578A, "call", "0x36c660"), (0x3765B3, "call", "0x36c660"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    implicit_ranges = []
    for opcode in range(OPCODE_COUNT):
        rva = DESCRIPTORS - opcode * 32
        opcode_index, reads, writes, offset = struct.unpack("<H6x2BH", read_rva(image, rva, 12))
        if reads or writes:
            begin = rva + 2 * (16 * (opcode_index + 1) + offset)
            implicit_ranges.append((begin, begin + 2 * (reads + writes)))
    start = min(begin for begin, _ in implicit_ranges)
    end = max(end for _, end in implicit_ranges)
    assert (start, end) == IMPLICIT_REGISTER_DATA
    return dict(ranges=ranges, methods=METHODS, repeat_register=repeat_register,
                implicit_register_data=dict(start_rva=start, end_rva=end, descriptors=len(implicit_ranges),
                                            sha256=hashlib.sha256(read_rva(image, start, end - start)).hexdigest()),
                synthetic_inputs=["decoded x86 instructions", "decoded register aliases", "runtime allocation and byte fill"])


class RegisterReadProbe(RecoveryScanProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(CONTEXT + 0x3C8, "Q", MC_INFO)
        self.put(CONTEXT + 0x3E8, "Q", BUILDER)
        for slot, method in METHODS:
            self.put(VTABLE + slot, "Q", method)

    def collect(self, row):
        self.heap_cursor, self.allocations = HEAP, {}
        self.put_instruction(INPUT, OPERANDS, self.opcodes[row.opcode], row.flags, row.location, row.operands)
        result = self.call(READS, ((UC_X86_REG_RCX, MASK), (UC_X86_REG_RDX, CONTEXT), (UC_X86_REG_R8, INPUT)), count=40_000)
        address, length, capacity = self.get(MASK, "Q2I")
        assert result == MASK and length in (0, WORD_COUNT) and capacity >= length
        assert self.get(MASK + 0x40, "I") == ((REGISTER_COUNT,) if length else (0,))
        assert self.instruction(INPUT) == row
        mask = self.get(address, f"{length}Q")
        registers = frozenset(i for i in range(64 * length) if mask[i // 64] & (1 << (i % 64)))
        return registers, self.normalize_reads()

    def normalize_reads(self):
        result = self.call(NORMALIZE, ((UC_X86_REG_RCX, REGISTER_SET), (UC_X86_REG_RDX, MASK), (UC_X86_REG_R8, MRI)), count=80_000)
        address, size, deleted, capacity = self.get(REGISTER_SET, "Q3I")
        assert result == REGISTER_SET and deleted == 0
        values = self.get(address, f"{capacity}H") if capacity else ()
        registers = frozenset(value for value in values if value not in (0xFFFF, 0xFFFE))
        assert len(registers) == size
        return registers


def compare(image, probe):
    names, uses, _ = decode_aliases(image)
    parents = superregisters(image)
    digest = hashlib.sha256()
    totals = dict(cases=0, normalized_read_sets=0, zeroing_xors=0, ignored_prefixes_or_cfi=0, repeat_counter_reads=0)

    def reg(name):
        return REGISTER, names.index(name)

    rax, rcx, rdx, eax, x1, x2 = map(reg, ("RAX", "RCX", "RDX", "EAX", "XMM1", "XMM2"))
    no_register = REGISTER, 0
    memory = (rdx, (IMMEDIATE, 1), no_register, (IMMEDIATE, 112), no_register)
    inputs = (
        ReadFixture("NOOP", ()), ReadFixture("MOV64rr", (rax, rdx), 1),
        ReadFixture("ADC64rr", (rax, rax, rdx), 1, ("EFLAGS",)),
        ReadFixture("MOV64rm", (rax, *memory), 1), ReadFixture("MOV64mr", (*memory, rax)),
        ReadFixture("VCVTSI2SSrr", (x1, x2, eax), 1, ("MXCSR",)),
        ReadFixture("VCVTSI2SSrm", (x1, x2, *memory), 1, ("MXCSR",)),
        ReadFixture("JCC_1", ((SYMBOL, ARENA + 0x800), (IMMEDIATE, 4)), 0, ("EFLAGS",)),
        ReadFixture("JMP64r", (rcx,)), ReadFixture("LEAVE64", (), 0, ("RBP", "RSP")),
        ReadFixture("CALL64pcrel32", ((SYMBOL, ARENA + 0x800),), 0, ("RSP", "SSP")),
        ReadFixture("MOVSB", (reg("RDI"), reg("RSI"), no_register), 0, ("EDI", "ESI", "DF")),
        ReadFixture("REP_MOVSB_64", (), 0, ("RCX", "RDI", "RSI")),
        ReadFixture("LOCK_PREFIX", (), prefix_or_cfi=True),
        ReadFixture("CFI_INSTRUCTION", ((IMMEDIATE, 1),), prefix_or_cfi=True),
        *(ReadFixture(opcode, (reg(destination), reg(destination), reg(source)), 1)
          for opcode, destination, sibling in (("XOR16rr", "AX", "DX"), ("XOR32rr", "EAX", "EDX"), ("XOR64rr", "RAX", "RDX"))
          for source in (destination, sibling)),
    )
    for fixture, flags, annotated in product(inputs, (0, REPEAT_PREFIX, REPEAT_PREFIX | 1, 0x40), (False, True)):
        operands = fixture.operands + (((MARKER, 0), (IMMEDIATE, 0xFA00)) if annotated else ())
        row = Instruction(fixture.opcode, flags, ARENA + 0x900, operands)
        expected = false_dependency_register_reads(
            row, uses, explicit_definitions=fixture.definitions, implicit_reads=map(names.index, fixture.implicit),
            repeat_register=rcx[1], prefix_or_cfi=fixture.prefix_or_cfi,
        )
        normalized = frozenset(parents[i] for i in expected if i)
        actual = probe.collect(row)
        assert actual == (expected, normalized), (fixture, flags, annotated, actual, expected, normalized)
        digest.update(json.dumps((row, sorted(actual[0]), sorted(actual[1]))).encode())
        totals["cases"] += 1
        totals["normalized_read_sets"] += bool(normalized)
        totals["zeroing_xors"] += row.opcode in ZEROING_XOR_OPCODES and operands[0] == operands[2]
        totals["ignored_prefixes_or_cfi"] += fixture.prefix_or_cfi
        totals["repeat_counter_reads"] += flags == REPEAT_PREFIX and not fixture.prefix_or_cfi

    for mask in ((), (0,), tuple(range(REGISTER_COUNT)), tuple(range(0, REGISTER_COUNT, 2))):
        probe.heap_cursor, probe.allocations = HEAP, {}
        probe.put_mask(MASK, INPUT_WORDS, mask)
        actual = probe.normalize_reads()
        assert actual == frozenset(parents[i] for i in mask if i)
        assert probe.get(INPUT_WORDS, f"{WORD_COUNT}Q") == words(mask)
        digest.update(json.dumps((mask, sorted(actual))).encode())
    return dict(**totals, standalone_normalization_cases=4, result_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    probe = RegisterReadProbe(image)
    result = dict(sha256=digest, **observe(args.dll, image, probe), comparison=compare(image, probe))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
