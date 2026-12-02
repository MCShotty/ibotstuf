import unittest

from ibot.reference.vector_masks import integer_compare_immediate, prepare_branch_comparison


class BranchComparisonTests(unittest.TestCase):
    def test_unmapped_condition_and_unchanged_producer_are_distinct(self):
        self.assertEqual(prepare_branch_comparison(0x4E6, 10, 2), ("reuse", 0))
        self.assertEqual(prepare_branch_comparison(0, 10, 13), ("leave", None))
        self.assertEqual(prepare_branch_comparison(0, 4, 13), ("insert_zero_compare", 32))
        self.assertEqual(prepare_branch_comparison(0, 4, 2), ("leave", None))

    def test_signed_and_unsigned_immediate_boundaries(self):
        for bits, name in ((32, "CMP32ri"), (64, "CMP64ri32")):
            for value in (-0x80000000, -1, 0, 0xFFFFFFFF):
                row = integer_compare_immediate(bits, 0x10036, value)
                self.assertEqual(row.opcode, name)
                self.assertEqual(row.operands, ((1, 54), (2, value)))
            for value in (-0x80000001, 0x100000000):
                self.assertIsNone(integer_compare_immediate(bits, 54, value))
        self.assertIsNone(integer_compare_immediate(16, 54, 0))
