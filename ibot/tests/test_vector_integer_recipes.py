import json
from pathlib import Path
import unittest

from ibot.reference.vector_integer_recipes import emit_i32_arithmetic_mask
from ibot.reference.vector_registers import X86VectorRegisterAllocator
from ibot.reference.x86_shortening import Instruction


class IntegerMaskRecipeTest(unittest.TestCase):
    def test_only_equality_builds_a_comparison_after_explicit_arithmetic(self):
        for cc in range(16):
            with self.subTest(condition=cc):
                registers = X86VectorRegisterAllocator()
                rows = emit_i32_arithmetic_mask("SHR32ri", 1, cc, 25, registers).instructions
                expected = ["VPSRLDYri"]
                if cc == 4:
                    expected.extend(("MOV32ri", "VMOVDI2PDIrr", "VBROADCASTSSYrr", "VPCMPEQDYrr"))
                self.assertEqual([row.opcode for row in rows], expected)

    def test_jne_uses_shift_result_and_keeps_the_encoded_count(self):
        registers = X86VectorRegisterAllocator(14)
        emitted = emit_i32_arithmetic_mask("SHL32ri", 33, 5, 25, registers)
        self.assertEqual(emitted.mask_register, 457)
        self.assertEqual(emitted.instructions, (Instruction("VPSLLDYri", 0, 0, ((1, 457), (1, 25), (2, 33))),))
        self.assertEqual(registers.next_ordinal, 15)

    def test_replay_recorded_native_instructions_and_allocation_order(self):
        receipt = Path(__file__).resolve().parents[1] / "evidence" / "intel-1.0.10072.1125" / "vectorizer-integer-recipes.json"
        for case in json.loads(receipt.read_text())["cases"]:
            with self.subTest(loads=case["header_loads"], opcode=case["form"], branch=case["condition"], source=case["source_input"]):
                registers = X86VectorRegisterAllocator(case["initial_ordinal"])
                model = emit_i32_arithmetic_mask(case["form"], case["immediate"], case["condition"], case["input_register"],
                                                  registers, copy_from_vector=case["source_input"] == "literal")
                native = tuple(
                    Instruction(row["opcode"], row["flags"], row["location"], tuple(map(tuple, row["operands"])))
                    for recipe in case["recipes"] for row in recipe["instructions"]
                )
                self.assertEqual(model.instructions, native)
                self.assertEqual(model.mask_register, case["mask_register"])
                self.assertEqual(registers.next_ordinal, case["final_ordinal"])
