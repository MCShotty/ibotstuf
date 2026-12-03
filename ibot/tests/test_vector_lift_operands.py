import unittest

from ibot.reference.vector_lift_operands import (
    EXPRESSION_INDEX, IMMEDIATE_INDEX, LiftedOperands, OperandDescriptor, lift_operands,
)


class VectorLiftOperandsTest(unittest.TestCase):
    def test_exchange_lifts_one_destination_and_keeps_repeated_reads(self):
        roots = (0, 3, 4, 3, 4)
        exchange = ((1, 1), (1, 2), (1, 1), (1, 2))
        result = lift_operands(exchange, OperandDescriptor(2, (), ()), roots)
        self.assertEqual(result, LiftedOperands(1, 3, (), (4, 3, 4)))

    def test_indexed_address_virtuals_and_trailing_annotations(self):
        operands = ((1, 400), (1, 1), (2, 4), (1, 404), (5, 37), (1, 0), (6, 0), (2, 12))
        result = lift_operands(operands, OperandDescriptor(1, (2,), (2, 3)), (0, 3, 3, 3))
        self.assertEqual(result, LiftedOperands(400, 400, (3,), (3, IMMEDIATE_INDEX, 404, EXPRESSION_INDEX, 3)))
        self.assertEqual(result.reads, (3, 404, 3))
