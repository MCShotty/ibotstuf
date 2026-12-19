import unittest

from ibot.reference.x86_relaxation import (
    fixup_needs_relaxation, pc_relative_displacement, widened_branch,
)


class BranchRelaxationTests(unittest.TestCase):
    def test_signed_byte_boundaries(self):
        for displacement, widen in ((-129, True), (-128, False), (127, False), (128, True)):
            with self.subTest(displacement=displacement):
                self.assertEqual(fixup_needs_relaxation(displacement, resolved=True), widen)

    def test_unresolved_displacement_requires_widening(self):
        self.assertTrue(fixup_needs_relaxation(0, resolved=False))

    def test_widened_opcode_depends_on_operand_size(self):
        for mode, suffix in ((16, "2"), (32, "4"), (64, "4")):
            with self.subTest(mode=mode):
                self.assertEqual(widened_branch("JCC_1", mode_bits=mode), f"JCC_{suffix}")
                self.assertEqual(widened_branch("JMP_1", mode_bits=mode), f"JMP_{suffix}")

    def test_displacement_uses_the_end_of_the_new_field(self):
        self.assertEqual(pc_relative_displacement(0x2082, 0x2001, 1), 128)
        self.assertEqual(pc_relative_displacement(0x2082, 0x2002, 4), 124)
