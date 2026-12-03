import unittest

from ibot.reference.vector_register_coloring import RegisterChoice, RegisterConstraints, SpillDecision, allocate_register_groups, choose_vector_register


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

    def test_exhausted_search_records_the_group_after_scanning_neighbor_slots(self):
        empty = frozenset()
        groups = ((400, 404, 408), (), (401, 405))
        conflicts = {v: RegisterConstraints(empty, empty, frozenset(group) - {v}) for group in groups for v in group}
        result = allocate_register_groups(groups, ((4,), (9,)), conflicts)
        self.assertEqual(result.choices, {400: RegisterChoice(4, 1), 401: RegisterChoice(9, 1)})
        self.assertEqual(result.spills, {404: SpillDecision(0, 0), 408: SpillDecision(1, 0), 405: SpillDecision(0, 2)})
        self.assertEqual(result.spill_group_count, 3)
