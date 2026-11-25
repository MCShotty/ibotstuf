import unittest

from ibot.reference.x86_shortening import shorten_opcode


class ShortenOpcodeTests(unittest.TestCase):
    immediate_forms = {"CMP64ri32": "CMP64ri8"}
    register = ((1, 121),)

    def test_compare_narrows_only_when_the_immediate_fits_signed_byte(self):
        for immediate, narrowed in ((-129, False), (-128, True), (127, True), (128, False), (255, False)):
            with self.subTest(immediate=immediate):
                operands = self.register + ((2, immediate),)
                self.assertEqual(shorten_opcode("CMP64ri32", operands, self.immediate_forms),
                                 "CMP64ri8" if narrowed else "CMP64ri32")

    def test_annotations_and_symbol_payloads_are_excluded(self):
        annotations = ((6, 0), (2, 512), (2, 0))
        for kind, value, expected in ((2, 5, "CMP64ri8"), (2, 512, "CMP64ri32"), (5, 5, "CMP64ri32")):
            with self.subTest(kind=kind, value=value):
                operands = self.register + ((kind, value),) + annotations
                self.assertEqual(shorten_opcode("CMP64ri32", operands, self.immediate_forms), expected)

    def test_mov_narrows_at_the_signed_32_bit_boundaries(self):
        limit = 1 << 31
        for immediate, narrowed in ((-limit - 1, False), (-limit, True), (limit - 1, True), (limit, False)):
            with self.subTest(immediate=immediate):
                operands = self.register + ((2, immediate),)
                self.assertEqual(shorten_opcode("MOV64ri", operands, self.immediate_forms),
                                 "MOV64ri32" if narrowed else "MOV64ri")

    def test_branch_opcode_change_depends_on_the_builder_classifier(self):
        operands = ((5, 1),)
        self.assertEqual(shorten_opcode("JMP_4", operands, {}, branch=True), "JMP_1")
        self.assertEqual(shorten_opcode("JMP_4", operands, {}), "JMP_4")
