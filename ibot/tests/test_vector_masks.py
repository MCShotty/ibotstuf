import unittest

from ibot.reference.vector_masks import integer_compare_immediate, prepare_branch_comparison, prescan_marks_branch_or_compare


class BranchComparisonTests(unittest.TestCase):
    def test_prescan_only_reads_tail_annotations_after_the_marker(self):
        descriptor = 1 << 10
        immediate = (2, 4 << 56)
        annotated = ((6, 0), immediate)
        self.assertFalse(prescan_marks_branch_or_compare(0, descriptor, annotated))
        self.assertTrue(prescan_marks_branch_or_compare(0, descriptor, (immediate,)))
        self.assertTrue(prescan_marks_branch_or_compare(0, descriptor, (*annotated, (1, 54))))
        self.assertTrue(prescan_marks_branch_or_compare(0x4E6, 0, annotated))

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
