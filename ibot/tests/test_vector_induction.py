import unittest

from ibot.reference.vector_induction import InductionFunction, Recurrence, definition_leaves, recognize_induction, zeroing_xor
from ibot.reference.vector_lift_values import BlockValues, Value, function_value
from ibot.reference.x86_shortening import Instruction


class VectorInductionTest(unittest.TestCase):
    def test_zeroing_compares_source_registers_and_discards_annotations(self):
        xor = Instruction("XOR64rr_ND", 0, 0, ((1, 51), (1, 54), (1, 54), (6, 0), (2, 4)))
        self.assertTrue(zeroing_xor(xor))
        self.assertFalse(zeroing_xor(xor._replace(operands=((1, 51), (1, 54), (1, 51)))))
        self.assertFalse(zeroing_xor(xor._replace(operands=((1, 51), (2, 7), (2, 7)))))
        self.assertFalse(zeroing_xor(xor._replace(opcode="VXORPSrr")))

    def test_cyclic_forwarding_requires_two_leaves_and_a_direct_read_by_the_update(self):
        start, step = Value("instruction", 0, 0), Value("instruction", 2, 0)
        header, other = Value("merge", 1, 51), Value("merge", 2, 51)
        blocks = {1: BlockValues((), (), {51: (start, other)}, {}, False),
                  2: BlockValues((), (), {51: (header, step)}, {0: (header,)}, False)}
        initial = Instruction("XOR64rr", 0, 0, ((1, 51),) * 3)
        add = Instruction("ADD64rm", 0, 0, ((1, 51), (1, 51), (1, 53), (2, 1), (1, 0), (2, 0), (1, 0)))
        rows = [(initial,), (), (add,)]
        root = function_value(20, header)
        functions = {20: InductionFunction(blocks, rows, set())}
        wanted = Recurrence(function_value(20, start), function_value(20, step))
        self.assertEqual(definition_leaves(root, functions), frozenset(wanted))
        def check(members=(1, 2)):
            return recognize_induction(root, 20, members, functions, {"ADD64rm": 0x270})
        self.assertEqual(check(), wanted)
        self.assertIsNone(check((2, 1)))
        blocks[2].reads[0] = (other,)
        self.assertIsNone(check())
        blocks[2].reads[0] = (header,)
        functions[20].stores.add((2, 0))
        self.assertIsNone(check())
