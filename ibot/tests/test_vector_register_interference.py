import unittest

from ibot.reference.vector_register_coloring import RegisterConstraints
from ibot.reference.vector_register_interference import initial_register_constraints, small_register_order


class RegisterInterferenceTest(unittest.TestCase):
    def test_touching_endpoints_conflict_within_a_class(self):
        live = {51: [(0, 4)], 52: [(7, 9)], 135: [(4, 20)], 400: [(8, 12), (4, 6)],
                404: [(12, 12)], 408: [(13, 17)], 405: [(1, 4)], 409: [(4, 4)], 413: []}
        graph = initial_register_constraints(live, {51, 52})
        self.assertEqual(graph[400], RegisterConstraints(frozenset((51, 52)), frozenset((51, 52)), frozenset((404,))))
        self.assertEqual(graph[405].first_exclusions, {135})
        self.assertEqual(graph[405].neighbors, {409})
        self.assertEqual(graph[408].neighbors, set())
        self.assertEqual(graph[413].first_exclusions, set())

    def test_span_count_and_then_pressure_break_ties(self):
        live = {r: [(1, 2)] for r in (400, 404, 408, 412, 405)}
        live[412].append((3, 4))
        def constraint(degree):
            return RegisterConstraints(frozenset(range(15)), frozenset(), frozenset(range(4000, 4000 + degree)))
        graph = {v: constraint(d) for v, d in ((400, 0), (404, 1), (408, 3), (412, 0), (405, 0))}
        self.assertEqual(small_register_order(live, graph), ((412, 408, 404, 400), (405,)))

    def test_native_size_boundary_counts_each_group_separately(self):
        c = RegisterConstraints(frozenset(), frozenset(), frozenset())
        ids = [400 + i * 4 for i in range(33)]
        live = {v: [] for v in ids + [401]}
        self.assertEqual(small_register_order(live, dict.fromkeys(ids[:-1] + [401], c)), (tuple(ids[:-1]), (401,)))
        with self.assertRaisesRegex(ValueError, "32 virtuals"):
            small_register_order(live, dict.fromkeys(ids, c))
