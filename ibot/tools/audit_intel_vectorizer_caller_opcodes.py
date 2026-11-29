"""Identify which native opcode decisions leave placeholders in the packed caller."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from .audit_intel_icp_index_vector import REGISTER
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_caller_emission import PACKED_OPCODES, VectorizerCallerEmissionProbe
from .audit_intel_vectorizer_opcode_tables import LOOKUP


ADMITTED, REQUEST, OPERATOR, NO_FALLBACK = 0x842550, 0x8425A3, 0x8425A9, 0x842ECF
RANGES = {
    "test_opcode_and_choose_regular_or_alternate_mapping": (0x842539, 0x8425B4),
    "test_a_different_lowering_path_after_membership_rejection": (0x842D86, 0x842DA9),
}
FMA, STORE = "VFMADD231SSm_Int", "MOV8mr"
LOCATIONS = {0x140: FMA, 0x15C: STORE}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x84254A, "call", "qword ptr [rax + 0x348]"), (0x842559, "je", "0x842d86"),
        (0x84255F, "cmp", "qword ptr [rsp + 0x78], 0"), (REQUEST, "call", "qword ptr [rax + 0x350]"),
        (0x842D94, "call", "qword ptr [rax + 0x770]"), (0x842DA3, "je", "0x842ecf"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["same admitted caller and floating-point helper from the caller emission replay",
                                         "the FMA uses the same base with or without a loop index",
                                         "the packed caller retains the original byte-store input in both cases"])


class VectorizerCallerOpcodeProbe(VectorizerCallerEmissionProbe):
    def __init__(self, image):
        super().__init__(image)
        for site in (ADMITTED, REQUEST, OPERATOR, NO_FALLBACK):
            self.machine.hook_add(UC_HOOK_CODE, self.record_opcode, begin=site, end=site)

    def signature_rows(self, callee, mode):
        rows = super().signature_rows(callee, mode)
        if not self.invariant_fma:
            return rows
        return tuple(row._replace(operands=(*row.operands[:5], (REGISTER, 0), *row.operands[6:])) if row.opcode == FMA else row
                     for row in rows)

    def record_opcode(self, uc, address, size, data):
        recipe = uc.reg_read(x86.UC_X86_REG_R13)
        node, = self.get(recipe + 0xA8, "Q")
        instruction, = self.get(node + 0x38, "Q")
        opcode, _, location = self.get(instruction, "IIQ")
        if location not in LOCATIONS:
            return
        name = LOCATIONS[location]
        assert self.opcode_name(opcode) == name
        if address == ADMITTED:
            assert name not in self.opcode_admission
            self.opcode_admission[name] = bool(uc.reg_read(x86.UC_X86_REG_RAX) & 255)
        elif address == REQUEST:
            assert name not in self.opcode_requests
            source_bits, target_bits, stack = (uc.reg_read(reg) for reg in (x86.UC_X86_REG_R8, x86.UC_X86_REG_R9, x86.UC_X86_REG_RSP))
            alternate, = self.get(stack + 0x20, "B")
            self.opcode_requests[name] = (source_bits, target_bits, bool(alternate))
        elif address == OPERATOR:
            assert name not in self.opcode_results
            result = uc.reg_read(x86.UC_X86_REG_RAX)
            self.opcode_results[name] = self.opcode_name(result) if result else None
        else:
            self.rejected_fallbacks.append(name)

    def check_opcodes(self, taken_exit, invariant_fma):
        self.invariant_fma = invariant_fma
        self.opcode_admission, self.opcode_requests, self.opcode_results, self.rejected_fallbacks = {}, {}, {}, []
        blocks, _, _ = self.lower_caller(taken_exit, "VMOVSSrm")
        assert self.opcode_admission == {FMA: True, STORE: False}
        assert self.opcode_requests == {FMA: (32, 256, invariant_fma)}
        fma_result = "VFMADD231PSYr" if invariant_fma else None
        assert self.opcode_results == {FMA: fma_result} and self.rejected_fallbacks == [STORE]
        packed = self.read_block_code(blocks[-1])
        expected = PACKED_OPCODES
        if invariant_fma:
            expected = (*expected[:6], "VBROADCASTSSYrm", fma_result, *expected[7:])
            broadcast, fma = packed[6:8]
            assert broadcast.operands[1] == (REGISTER, self.register_ids["RBX"])
            assert broadcast.operands[3] == (REGISTER, 0) and fma.operands[-1] == broadcast.operands[0]
        else:
            fma = packed[6]
            assert fma.opcode == "PHI" and fma.location == 0 and len(fma.operands) == 8
            assert fma.operands[3] == (REGISTER, self.register_ids["RBX"])
        assert tuple(row.opcode for row in packed) == expected and packed[-5] == Row("PHI", 0)

        builder, = self.get(self.context + 0x3E8, "Q")
        self.put(self.stack_pointer + 0x28, "B", 0)
        mapped = self.call(LOOKUP, ((x86.UC_X86_REG_RCX, builder), (x86.UC_X86_REG_RDX, self.opcodes[STORE]),
                                   (x86.UC_X86_REG_R8, 8), (x86.UC_X86_REG_R9, 64)), count=2_000)
        assert self.opcode_name(mapped) == "VMOVPQI2QImr"
        return dict(taken_exit=taken_exit, invariant_fma=invariant_fma, membership=self.opcode_admission,
                    requests=self.opcode_requests, results=self.opcode_results, rejected_fallbacks=self.rejected_fallbacks,
                    direct_byte_lookup=self.opcode_name(mapped), fma_operands=len(fma.operands),
                    packed_opcodes=expected, placeholders=expected.count("PHI"))


def compare(probe):
    witnesses = [probe.check_opcodes(*args) for args in product((False, True), repeat=2)]
    return dict(cases=len(witnesses), alternate_packed_fmas=sum(row["invariant_fma"] for row in witnesses), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerCallerOpcodeProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
