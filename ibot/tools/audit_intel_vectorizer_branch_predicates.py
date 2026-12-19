"""Trace all ordinary x86 Jcc conditions from a scalar compare into Intel's published packed helpers."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.vector_masks import compare_immediate, lifted_branch_predicate
from .audit_intel_icp_index_vector import IMMEDIATE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_float_execution import ArithmeticArms, encode_case, host, input_words
from .audit_intel_vectorizer_float_helper import PREDICATE_CALL, PREDICATE_RETURN, SELECT_PREDICATE
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import MASK64, VTABLE


CONVERT, DISPATCH_TABLE = 0x3A3F00, 0x3A3F5C
READ_CONDITION, CONVERTED, CLASS_770, CLASS_278, STORE = 0x348696, 0x3486AC, 0x3486C6, 0x3486E5, 0x348827
NAMES = ("jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg")
RANGES = {
    "extract_branch_condition_and_classify_its_producer": (0x348679, 0x3486ED),
    "store_lifted_comparison_selector": (STORE, 0x34882E),
    "map_x86_condition_to_selector": (CONVERT, DISPATCH_TABLE),
    "consume_selector_from_source_recipe": (0x842FD1, 0x843001),
    "select_final_packed_comparison": (SELECT_PREDICATE, 0x3A72A5),
}


def observe(dll, image):
    ins, spans = observe_instruction_ranges(dll, image, RANGES)
    for site, args in ((0x348690, "qword ptr [rax + 0x940]"), (0x3486A0, "r8, qword ptr [rdx + 0x1a0]"),
                       (0x3486B8, "r8, qword ptr [rdx + 0x770]"), (0x3486D8, "rax, qword ptr [rdx + 0x278]"),
                       (STORE, "qword ptr [rdi + 0x170], rbx"), (0x842FE6, "rdx, qword ptr [rdx + 0x170]"),
                       (PREDICATE_CALL, "qword ptr [rax + 0x320]")):
        assert ins[site].op_str == args
    for slot, target in ((0x940, 0x39DE20), (0x1A0, CONVERT), (0x770, 0x3A3120), (0x278, 0x39D3D0),
                         (0x320, SELECT_PREDICATE)):
        assert image.get_qword_at_rva(VTABLE + slot) == image.OPTIONAL_HEADER.ImageBase + target
    raw = image.get_data(DISPATCH_TABLE, 14 * 4)
    jump_targets = struct.unpack("<14I", raw)
    for cc, destination in enumerate(jump_targets, 2):
        instruction = ins[destination]
        selector = 0 if instruction.mnemonic == "xor" else instruction.operands[1].imm
        assert ins[destination + instruction.size].mnemonic == "ret" and selector == lifted_branch_predicate(cc)
    return spans, dict(rva=DISPATCH_TABLE, targets=jump_targets, sha256=hashlib.sha256(raw).hexdigest())


class PredicateArms(ArithmeticArms):
    def __init__(self, image):
        super().__init__(image)
        self.tracing = False
        for site in (READ_CONDITION, CONVERTED, CLASS_770, CLASS_278, STORE, PREDICATE_CALL, PREDICATE_RETURN):
            self.machine.hook_add(UC_HOOK_CODE, self.record, begin=site, end=site)

    def record(self, machine, pc, size, data):
        if not self.tracing or not self.nested:
            return
        reg = machine.reg_read
        if pc == PREDICATE_CALL:
            recipe = reg(x86.UC_X86_REG_R13)
            origin, = self.get(recipe + 0xA8, "Q")
            assert origin == self.origin and self.get(origin + 0x170, "Q") == (reg(x86.UC_X86_REG_RDX),)
            self.readbacks.append(reg(x86.UC_X86_REG_RDX))
            return
        if pc == PREDICATE_RETURN:
            self.immediates.append(reg(x86.UC_X86_REG_EAX))
            return
        origin = reg(x86.UC_X86_REG_RDI)
        raw, = self.get(origin + 0x38, "Q")
        if self.opcode_name(self.get(raw, "I")[0]) != "VUCOMISSrr":
            return
        if pc == READ_CONDITION:
            raw_branch, = self.get(reg(x86.UC_X86_REG_RSP) + 0xA0, "Q")
            name, _, _, operands = self.instruction(raw_branch)
            assert name == "JCC_1" and operands[-1] == (IMMEDIATE, self.condition)
            assert self.get(origin + 0x170, "Q") == (MASK64,)
            self.origin = origin
            self.conditions.append(reg(x86.UC_X86_REG_EAX))
        elif pc == CONVERTED:
            self.selectors.append(reg(x86.UC_X86_REG_EAX))
        elif pc == STORE:
            assert origin == self.origin
            self.stores.append(reg(x86.UC_X86_REG_RBX))
        else:
            self.classes.append((hex(0x770 if pc == CLASS_770 else 0x278), bool(reg(x86.UC_X86_REG_AL))))

    def inspect(self, encoder, decoder, condition, double_taken):
        self.origin, self.condition = 0, condition
        self.conditions, self.selectors, self.classes, self.stores, self.readbacks, self.immediates = [], [], [], [], [], []
        self.tracing = True
        try:
            case = encode_case(self, encoder, decoder, 6, condition, double_taken)
        finally:
            self.tracing = False
        assert self.conditions == [condition]
        assert self.selectors == self.stores == self.readbacks == [lifted_branch_predicate(condition)]
        assert self.immediates == [case["immediate"]] == [compare_immediate(self.selectors[0])]
        assert self.classes == [("0x770", False), ("0x278", True)]
        return dict(case, branch=NAMES[condition], lifted_selector=self.selectors[0], producer_class_checks=self.classes,
                    helper_registrations=self.requests, helper_cache_hits=self.cache_hits)


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    spans, jump_table = observe(dll, image)
    probe, encoder = PredicateArms(image), EmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    controls = (*range(17), 0xFF, 0xFFFFFFFF, 1 << 32, (1 << 32) + 5, (1 << 32) + 15, MASK64)
    converted = [probe.call(CONVERT, ((x86.UC_X86_REG_RDX, cc),)) for cc in controls]
    assert converted == [lifted_branch_predicate(cc) for cc in controls]
    cases = [probe.inspect(encoder, decoder, cc, arm) for cc, arm in product(range(16), (False, True))]
    for arm in (False, True):
        codes = {(case["immediate"], case["packed"]) for case in cases if case["double_on_taken"] == arm}
        assert len(codes) == 2 and {immediate for immediate, _ in codes} == {0, 4}
    words = input_words()
    totals = host(cases, words, record_conditions=True)
    return dict(sha256=REFERENCE_SHA256, ranges=spans, condition_jump_table=jump_table, controls=list(zip(controls, converted)),
                fixtures=["one decoded VUCOMISSrr feeding a two-return arithmetic helper with a single x86 Jcc",
                          "original planner, packed compare emitter, helper registration and three redirected caller sites",
                          "Linux AVX2 host execution of original-encoded scalar and packed helpers and a scalar flags copy"],
                input_words=[f"{word:08x}" for word in words], published_helpers=len(cases), hardware=totals, cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
