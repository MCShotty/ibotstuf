"""Compare a portable i32 mask emitter with Intel at the instruction-recipe boundary."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import x86_const as x86

from ibot.reference.vector_integer_recipes import emit_i32_arithmetic_mask, has_packed_accumulator_result
from ibot.reference.vector_registers import X86VectorRegisterAllocator
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_integer_masks import IntegerMaskProbe, encode_case
from .audit_intel_vectorizer_plan_emission import DISPATCH, MASK_INPUT, RECIPE_RETURN
from .audit_intel_x86_emission import EmissionProbe


FORMS = ("ADD32ri8", "AND32ri", "SHL32ri", "SHR32ri")
IMMEDIATES_BY_LOADS = {2: (-1, 7, 32, 33), 6: (1, 0x55555555, 3, 3), 10: (1, 0x55555555, 33, 32)}


class RecipeProbe(IntegerMaskProbe):
    def run(self, shape, flags, condition, taken_exit):
        return super().run(f"head_{self.header_loads}", flags, condition, taken_exit)

    def start_model(self, before):
        header = self.read_block_code(self.pointer_vector(self.helper + 0x3E0)[0])
        scalar, branch = header[-2:]
        copy = header[-3].opcode == "VMOVPDI2DIrr"
        branch_operand, condition = branch.operands[-1]
        if has_packed_accumulator_result(scalar.opcode):
            (kind, immediate), = scalar.operands
            dest = incoming = (REGISTER, self.register_ids["EAX"])
        else:
            dest, incoming, (kind, immediate) = scalar.operands
            assert dest == incoming == (REGISTER, self.register_ids["ECX"])
        assert branch_operand == kind == IMMEDIATE
        if copy:
            assert header[-3].operands == (dest, (REGISTER, self.register_ids["XMM0"]))
            # Upstream vectorization of the scalar load has already assigned its result register.
            load_result = before[-2]
            assert load_result.opcode == "VMOVDQUYrr" and load_result.operands[0] == (REGISTER, self.register_ids["YMM0"])
            source = load_result.operands[0][1]
        else:
            source = incoming[1]
        self.target, = self.get(self.module + 0x1E0, "Q")
        base, self.start_ordinal = self.get(self.target + 0x28, "2Q")
        assert base == 400
        self.registers = X86VectorRegisterAllocator(self.start_ordinal)
        self.expected = emit_i32_arithmetic_mask(scalar.opcode, immediate, condition, source, self.registers, copy_from_vector=copy)
        self.offset = 0
        self.input_register = source

    def observe_integer(self, machine, pc, size, data):
        super().observe_integer(machine, pc, size, data)
        if not self.trace_integer:
            return
        reg = machine.reg_read
        if pc == DISPATCH:
            recipe = reg(x86.UC_X86_REG_RCX)
            if self.get(recipe + 8, "B") != (36,):
                return
            origin, = self.get(recipe + 0xA8, "Q")
            raw, = self.get(origin + 0x38, "Q")
            name = self.opcode_name(self.get(raw, "I")[0])
            if name in ("VMOVPDI2DIrr", self.form, "CMP32ri"):
                assert self.pending is None
                body, = self.get(reg(x86.UC_X86_REG_RDX) + 0x58, "Q")
                before = self.read_block_code(body)
                if self.expected is None:
                    self.start_model(before)
                self.pending = name, body, before, self.get(self.target + 0x30, "Q")[0]
        elif pc == RECIPE_RETURN and self.pending is not None:
            name, body, before, ordinal = self.pending
            after = self.read_block_code(body)
            assert after[:len(before) - 1] == before[:-1] and after[-1] == before[-1]
            new = after[len(before) - 1:-1]
            native = tuple(Instruction(r.opcode, r.flags, r.location, r.operands) for r in new)
            assert native and native == self.expected.instructions[self.offset:self.offset + len(native)]
            self.offset += len(native)
            end, = self.get(self.target + 0x30, "Q")
            self.events.append(dict(scalar_recipe=name, ordinal_before=ordinal, ordinal_after=end,
                                    instructions=[r._asdict() for r in native]))
            self.pending = None
        elif pc == MASK_INPUT:
            assert self.offset == len(self.expected.instructions)
            assert self.get(self.target + 0x30, "Q")[0] >= self.registers.next_ordinal
            assert self.events[-1]["ordinal_after"] == self.registers.next_ordinal
            raw, = self.get(self.mask_value + 0x38, "Q")
            assert self.instruction(raw)[3][0] == (REGISTER, self.expected.mask_register)

    def verified_case(self, encoder, decoder, header_loads, form, immediate, condition, local):
        self.header_loads, self.events = header_loads, []
        self.pending = self.expected = None
        leaf = encode_case(self, encoder, decoder, form, immediate, condition, local)
        names = (["VMOVPDI2DIrr"] if local else []) + [form] + (["CMP32ri"] if condition == 4 else [])
        assert [e["scalar_recipe"] for e in self.events] == names
        assert self.pending is None and self.offset == len(self.expected.instructions)
        return leaf

    def compare(self, encoder, decoder, header_loads, form, immediate, condition, local, previous):
        leaf = self.verified_case(encoder, decoder, header_loads, form, immediate, condition, local)
        matched = header_loads == 6
        if matched:
            prior = previous[form, immediate, condition, leaf["source_input"]]
            assert leaf["scalar"] == prior["scalar"] and leaf["packed"] == prior["packed"]
        return dict(header_loads=header_loads, form=form, immediate=immediate, condition=condition,
                    source_input=leaf["source_input"], input_register=self.input_register, initial_ordinal=self.start_ordinal,
                    final_ordinal=self.registers.next_ordinal, mask_register=self.expected.mask_register, recipes=self.events,
                    published_helper_sha256=hashlib.sha256(bytes.fromhex(leaf["packed"])).hexdigest(),
                    previous_machine_bytes_matched=matched)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    evidence = Path(__file__).resolve().parents[1] / "evidence" / "intel-1.0.10072.1125" / "vectorizer-integer-masks.json"
    prior = json.loads(evidence.read_text())
    assert prior["sha256"] == REFERENCE_SHA256
    previous = {(c["form"], c["immediate"], c["condition"], c["source_input"]): c for c in prior["cases"]}
    image = pefile.PE(data=data, fast_load=True)
    probe, encoder = RecipeProbe(image), EmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    cases, totals = [], Counter()
    for loads, immediates in IMMEDIATES_BY_LOADS.items():
        for (form, value), condition, local in product(zip(FORMS, immediates, strict=True), (4, 5), (False, True)):
            case = probe.compare(encoder, decoder, loads, form, value, condition, local, previous)
            cases.append(case)
            totals.update(helpers=1, recipes=len(case["recipes"]), instructions=sum(len(r["instructions"]) for r in case["recipes"]),
                          temporary_registers=case["final_ordinal"] - case["initial_ordinal"],
                          previous_machine_pairs=int(case["previous_machine_bytes_matched"]))
    return dict(sha256=REFERENCE_SHA256, inputs=["decoded scalar instructions", "resolved input register",
                "module's next register ordinal before the first modeled recipe"], totals=totals, cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
