import unittest

from ibot.reference.decoded_mispredict import measured_region_size


class RegionSizeTests(unittest.TestCase):
    def test_pending_shared_block_counts_twice_only_in_one_arm_order(self):
        successors = {0: (1, 4), 1: (2, 3), 2: (3,), 3: (4,), 4: ()}
        counts = {0: 4, 1: 3, 2: 4, 3: 3, 4: 5}
        self.assertEqual(measured_region_size(0, 4, successors, counts), (13, 4))
        successors[1] = (3, 2)
        self.assertEqual(measured_region_size(0, 4, successors, counts), (10, 3))
