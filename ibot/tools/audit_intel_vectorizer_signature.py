"""Replay the forward vectorizer's x86 opcode signature and opcode classifier."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.vectorization import (
    PACKED_OPCODES, SIGNATURE_OPCODES, WIDTH_SENSITIVE_STORE, classify_packed_opcode, matches_loop_opcode_signature,
)
from .audit_intel_icp_index_vector import IndexVectorProbe
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import BUILDER, MASK64, OPCODE_COUNT, VTABLE, map_ranges


SIGNATURE, CLASSIFY = 0x3A8F30, 0x3A90B0
HISTOGRAM, SENTINEL = 0x7000000, 0x7000080
RANGES = {
    "forward_vectorizer_function_admission_call": (0x3470B0, 0x347101),
    "callee_count_and_opcode_signature_gate": (0x33FE55, 0x33FE87),
    "match_loop_opcode_signature": (SIGNATURE, CLASSIFY),
    "classify_packed_opcode": (CLASSIFY, 0x3A912F),
}
CONSTANTS = (0x3A8F55, 0x3A8F63, 0x3A8F6E, 0x3A8F76, 0x3A8F7E, 0x3A8F86, 0x3A8F8E,
             0x3A8F96, 0x3A8F9E, 0x3A8FA6, 0x3A8FAE, 0x3A8FB6, 0x3A8FBE)
COOKIE = 0x215BEC0


def observe(path, image, probe):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert tuple(instructions[site].operands[1].imm for site in CONSTANTS) == SIGNATURE_OPCODES
    for site, mnemonic, operands in (
        (0x3470B4, "cmp", "byte ptr [r12 + 0xf9], 0"), (0x3470F8, "call", "0x33f8d0"),
        (0x33FE55, "cmp", "qword ptr [rbp - 0x29], 1"), (0x33FE5C, "cmp", "r15, 3"),
        (0x33FE70, "call", "qword ptr [rax + 0x360]"), (0x3A9034, "lea", "rdx, [rcx - 1]"),
        (0x3A9117, "cmp", "r8, 8"), (0x3A9127, "cmove", "rax, rcx"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    base = image.OPTIONAL_HEADER.ImageBase
    for slot, target in ((0x360, SIGNATURE), (0x368, CLASSIFY)):
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == base + target
    return dict(ranges=ranges, vectorizer_entry_rva=0x346F40,
                signature_pairs=[(probe.opcode_name(opcode - 1), probe.opcode_name(opcode))
                                 for opcode in SIGNATURE_OPCODES],
                packed_class_zero=[probe.opcode_name(opcode) for opcode in sorted(PACKED_OPCODES)],
                width_eight_class_one=probe.opcode_name(WIDTH_SENSITIVE_STORE),
                caller_gate_source="pass-gates.json",
                fixtures=["opcode histograms with native ordered tree shape", "runtime memory services"])


class VectorizerSignatureProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        code = (RANGES["match_loop_opcode_signature"], RANGES["classify_packed_opcode"], (0x3BAB10, 0x3BAB2E))
        map_ranges(self.machine, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((COOKIE, COOKIE + 8),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(HISTOGRAM, 0x4000, UC_PROT_READ | UC_PROT_WRITE)

    def signature(self, counts):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.put(HISTOGRAM, "2Q", SENTINEL, len(counts))
        put_address_tree(self, SENTINEL, counts.items(), stride=0x30)
        admitted = self.call(SIGNATURE, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, HISTOGRAM)), count=5000)
        assert admitted in (0, 1) and not self.allocations
        return bool(admitted)

    def classify(self, opcode, width):
        self.call(CLASSIFY, ((UC_X86_REG_RDX, opcode), (UC_X86_REG_R8, width)), count=64)
        value = self.machine.reg_read(UC_X86_REG_RAX)
        return -1 if value == MASK64 else value


def histograms():
    for offsets in product((-1, 0), repeat=len(SIGNATURE_OPCODES)):
        yield "paired_choices", set(opcode + offset for opcode, offset in zip(SIGNATURE_OPCODES, offsets, strict=True))
    yield "empty", set()
    for offset in (-1, 0):
        all_opcodes = {opcode + offset for opcode in SIGNATURE_OPCODES}
        for opcode in SIGNATURE_OPCODES:
            absent = all_opcodes - {opcode, opcode - 1}
            yield "missing_group", absent
            for offset_outside in (-2, 1):
                yield "neighbor", absent | {opcode + offset_outside}
        for extras in ((0, 1, 0x454, OPCODE_COUNT), (MASK64,), tuple(range(32))):
            yield "with_extra_opcodes", all_opcodes | set(extras)


def compare(probe):
    signatures, classification = Counter(), Counter()
    for name, opcodes in histograms():
        counts = {opcode: (i % 7) for i, opcode in enumerate(sorted(opcodes))}
        actual = probe.signature(counts)
        assert actual == matches_loop_opcode_signature(opcodes), (name, sorted(opcodes))
        signatures.update(cases=1, admitted=actual, rejected=not actual)
        if name == "paired_choices":
            assert actual
    for opcode, width in product(range(OPCODE_COUNT), (4, 8)):
        actual = probe.classify(opcode, width)
        assert actual == classify_packed_opcode(opcode, width), (opcode, width, actual)
        classification[actual] += 1
    for opcode, width in product((*sorted(PACKED_OPCODES), WIDTH_SENSITIVE_STORE, MASK64, OPCODE_COUNT),
                                 (0, 1, 7, 8, 9, 16, (1 << 32) + 8, MASK64)):
        actual = probe.classify(opcode, width)
        assert actual == classify_packed_opcode(opcode, width), (opcode, width, actual)
        classification[actual] += 1
    return dict(signature_cases=dict(signatures), classification_results=dict(sorted(classification.items())))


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
    probe = VectorizerSignatureProbe(image)
    result = dict(sha256=digest, **observe(args.dll, image, probe), **compare(probe))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
