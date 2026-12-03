import unittest

from ibot.reference.vector_register_coloring import RegisterConstraints
from ibot.reference.vector_register_saves import (
    RegisterAccesses, covered_live_intervals, discover_registers, integer_save_plan, ordinary_region_registers,
    refine_region_conflicts,
)


class RegionRegisterSaveTest(unittest.TestCase):
    def test_first_access_and_tied_inputs(self):
        rows = (RegisterAccesses((51, 28, 400), (51, 60, 247, 401, 0)),
                RegisterAccesses((60, 247, 248, 401, 0), (28,)))
        result = discover_registers(rows, {51, 60})
        self.assertEqual(result.registers, {28, 51, 60, 247, 248, 400, 401})
        self.assertEqual(result.exempt_integers, {51})
        self.assertEqual(result.exempt_other, {28, 248})

    def test_boundaries_and_zero_register_inputs(self):
        rows = [(3, 4, ()), (9, 0, (7, 0)), (10, 8, (5,)), (12, 9, (2,))]
        self.assertEqual(ordinary_region_registers(rows, [(9, 11)]), {7, 0, 8, 5})

    def test_coverage_preserves_holes_and_ignores_empty_spans(self):
        self.assertTrue(covered_live_intervals([(2, 6), (10, 10)], [(4, 6), (2, 4)]))
        self.assertFalse(covered_live_intervals([(2, 6)], [(2, 4), (5, 6)]))
        self.assertFalse(covered_live_intervals([(2, 6)], [(6, 8)]))
        self.assertTrue(covered_live_intervals([], []))

    def test_second_pass_and_final_union(self):
        c = RegisterConstraints(frozenset((1, 2, 3)), frozenset((1, 2, 3)), frozenset((408,)))
        graph, preserved = refine_region_conflicts({400: [(1, 5)], 404: [(1, 8)]}, [(1, 5)], {1},
                                                  {400: c, 404: c}, {1, 2})
        self.assertEqual(graph[400], RegisterConstraints(c.first_exclusions, frozenset((1, 3)), c.neighbors))
        self.assertEqual(graph[404], c)
        self.assertEqual(preserved, {2})
        self.assertEqual(integer_save_plan(preserved, (9, 1, 2, 9), {2, 9}), (1, 2))
