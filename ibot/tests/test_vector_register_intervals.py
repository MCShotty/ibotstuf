import unittest

from ibot.reference.vector_register_intervals import register_intervals
from ibot.reference.vector_register_saves import RegisterAccesses


class RegisterIntervalTest(unittest.TestCase):
    def test_revisiting_loop_keeps_first_definition_extent(self):
        edges = ((1,), (1, 2), ())
        bounds = {0: (0, 8), 1: (16, 32), 2: (40, 48)}
        rows = {0: [(0, RegisterAccesses((400,), ()))], 1: [(16, RegisterAccesses((400,), (400,)))], 2: []}
        ranges, scans = register_intervals((0, 1, 2), edges, bounds, rows, (400, 55), ())
        self.assertEqual(ranges, {400: ((5, 8), (16, 17), (21, 24), (21, 32)), 55: ()})
        self.assertEqual([s.block for s in scans], [2, 1, 0, 1])

    def test_terminal_live_register_and_latest_read(self):
        bounds = {0: (0, 24), 1: (32, 32)}
        rows = {0: [(0, RegisterAccesses((51,), (60,))), (8, RegisterAccesses((), (60,)))], 1: []}
        ranges, scans = register_intervals((0, 1), ((1,), ()), bounds, rows, (51, 60), (51,))
        self.assertEqual(ranges, {51: ((5, 24), (32, 32)), 60: ((0, 9),)})
        self.assertEqual(scans[-1].entry_endpoints, {60: 9})
