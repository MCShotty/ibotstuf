import unittest

from ibot.reference.vector_memory_dependencies import DependenceScan, scan_dependences


class VectorMemoryDependencesTest(unittest.TestCase):
    def test_retains_order_and_maximum_severity(self):
        comparisons = [(1, 1, 1), (1, 2, 0), (2, 3, 4), (2, 4, 6)]
        self.assertEqual(scan_dependences(comparisons), DependenceScan(2, 4, (comparisons[0], *comparisons[2:])))
        self.assertEqual(scan_dependences(comparisons, collect_details=False), DependenceScan(1, 1, None))

    def test_limit_clears_details_and_preserves_the_verdict(self):
        safe = [(0, i, 3) for i in range(100)]
        self.assertEqual(scan_dependences(safe[:-1]).details, tuple(safe[:-1]))
        self.assertEqual(scan_dependences(safe), DependenceScan(0, 100, None))
        self.assertEqual(scan_dependences([*safe, (1, 2, 0), (2, 4, 7), (4, 6, 0)]),
                         DependenceScan(2, 102, None))
        self.assertTrue(scan_dependences([(0, 1, 0)], detail_limit=0).safe)
        self.assertIsNone(scan_dependences([(0, 1, 0)], detail_limit=0).details)
        self.assertEqual(scan_dependences([], detail_limit=0).details, ())
