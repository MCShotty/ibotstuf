import unittest

from ibot.reference.vector_immediates import immediate_broadcast, keeps_vector_immediate, register_broadcast
from ibot.reference.vector_masks import (
    branch_condition_for_integer_predicate, integer_compare_immediate, integer_compare_register_opcode,
    lifted_branch_predicate, packed_integer_compare, prepare_branch_comparison, prescan_marks_branch_or_compare,
)


class BranchComparisonTests(unittest.TestCase):
    def test_scalar_register_compare_uses_resolved_type_width(self):
        self.assertEqual(integer_compare_register_opcode(32), "CMP32rr")
        self.assertEqual(integer_compare_register_opcode(64), "CMP64rr")
        for width in (16, 128, (1 << 32) + 32):
            self.assertIsNone(integer_compare_register_opcode(width))

    def test_machine_branch_condition_inverts_integer_predicates(self):
        conditions = (4, 5, 7, 3, 2, 6, 15, 13, 12, 14)
        for predicate, condition in enumerate(conditions, 32):
            self.assertEqual(branch_condition_for_integer_predicate(predicate), condition)
            self.assertEqual(lifted_branch_predicate(condition), predicate)
        for predicate in (0, 31, 42, -1):
            self.assertEqual(branch_condition_for_integer_predicate(predicate), 0)
        self.assertEqual(branch_condition_for_integer_predicate((1 << 32) + 32), 4)

    def test_compare_and_broadcast_read_different_widths(self):
        wide = (1 << 32) + 256
        self.assertEqual(packed_integer_compare(32, 256), "VPCMPEQDYrr")
        self.assertIsNone(packed_integer_compare(32, wide))
        self.assertIsNone(packed_integer_compare(33, 256))
        self.assertEqual(register_broadcast(32, wide, 3, 7), register_broadcast(32, 256, 3, 7))
        self.assertEqual(immediate_broadcast(64, 256, 3, 7, 4, 0), ())
        rows = immediate_broadcast(32, wide, 0x10003, 7, 4, (1 << 64) - 2)
        self.assertEqual([r.operands for r in rows], [((1, 4), (2, -2)), ((1, 7), (1, 4)), ((1, 3), (1, 7))])

    def test_immediate_retention_uses_the_machine_name_prefix(self):
        for opcode in ("SHR32ri", "SHLD32rri8", "VROUNDSSri_Int"):
            self.assertTrue(keeps_vector_immediate(opcode))
        for opcode in ("SAR32ri", "VPSLLDYri", "ADD32ri8"):
            self.assertFalse(keeps_vector_immediate(opcode))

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
