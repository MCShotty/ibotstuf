import unittest

from ibot.reference.decoded_mispredict import measured_region_size
from ibot.reference.mispredict import build_nested_regions


class RegionSizeTests(unittest.TestCase):
    def test_long_single_arm_reaches_the_exit_before_size_rejection(self):
        end = 4096
        successors = {i: (i + 1,) for i in range(1, end)}
        successors.update({0: (end, 1), end: ()})
        result = build_nested_regions(0, successors, {0: end}, {0: 0}, frozenset())
        self.assertTrue(result.admitted)
        self.assertEqual(len(dict(result.members)[0]), end - 1)

    def test_pending_shared_block_counts_twice_only_in_one_arm_order(self):
        successors = {0: (1, 4), 1: (2, 3), 2: (3,), 3: (4,), 4: ()}
        counts = {0: 4, 1: 3, 2: 4, 3: 3, 4: 5}
        self.assertEqual(measured_region_size(0, 4, successors, counts), (13, 4))
        successors[1] = (3, 2)
        self.assertEqual(measured_region_size(0, 4, successors, counts), (10, 3))
