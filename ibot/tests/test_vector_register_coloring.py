import unittest

from ibot.reference.vector_register_coloring import RegisterChoice, RegisterConstraints, choose_vector_register


class VectorRegisterColoringTest(unittest.TestCase):
    def test_both_passes_skip_interfering_neighbors(self):
        constraint = RegisterConstraints(frozenset((3, 7)), frozenset((7,)), frozenset((404, 412)))
        self.assertEqual(choose_vector_register((7, 3, 5), constraint, {404: 5, 500: 3}), RegisterChoice(3, 2))
        self.assertIsNone(choose_vector_register((7, 3, 5), constraint, {404: 5, 412: 3}))

    def test_preserves_class_order_and_separate_exclusions(self):
        constraint = RegisterConstraints(frozenset((4,)), frozenset((4, 1)), frozenset())
        self.assertEqual(choose_vector_register((4, 9, 1), constraint, {}), RegisterChoice(9, 1))
        self.assertEqual(choose_vector_register((4, 1, 9), constraint, {}), RegisterChoice(1, 1))
        self.assertIsNone(choose_vector_register((), constraint, {}))
