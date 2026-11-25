import unittest

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.promotion import (
    TargetPrefix, TargetProfile, block_admits_promotion, frequency_prefix,
    mispredict_prefix, trial_target_count,
)


class PromotionTargetTests(unittest.TestCase):
    def test_block_minimum_and_limit(self):
        self.assertFalse(block_admits_promotion(UNKNOWN_COUNT))
        self.assertFalse(block_admits_promotion(99))
        self.assertTrue(block_admits_promotion(100))
        self.assertTrue(block_admits_promotion(UNKNOWN_COUNT, 0))
        self.assertEqual(trial_target_count(5), 3)
        self.assertEqual(trial_target_count(5, override=4), 4)
        self.assertEqual(trial_target_count(5, general_limit=0), 5)

    def test_frequency_uses_total_and_remaining_with_inclusive_cutoffs(self):
        equal_remaining = tuple(TargetProfile(count, 1) for count in (50, 30, 20))
        self.assertEqual(frequency_prefix(equal_remaining, 100, 3, 30, 50), TargetPrefix(2, 2))
        below_remaining = tuple(TargetProfile(count, 1) for count in (40, 35, 25))
        self.assertEqual(frequency_prefix(below_remaining, 100, 3, 30, 50), TargetPrefix(0, 0))
        below_total = tuple(TargetProfile(count, 1) for count in (80, 12, 8))
        self.assertEqual(frequency_prefix(below_total, 100, 3, 30, 50), TargetPrefix(1, 1))

    def test_index_loop_stops_at_first_record_with_multiple_indices(self):
        targets = (TargetProfile(40, 3, 1), TargetProfile(30, 6, 2), TargetProfile(30, 1, 1))
        self.assertEqual(frequency_prefix(targets, 100, 3, 5, 30), TargetPrefix(3, 10))
        self.assertEqual(
            frequency_prefix(targets, 100, 3, 5, 30, by_target=False), TargetPrefix(1, 3),
        )

    def test_mispredict_path_stops_at_threshold_and_rejects_undercoverage(self):
        targets = (TargetProfile(60, 7), TargetProfile(30, 3), TargetProfile(10, 0))
        self.assertEqual(mispredict_prefix(targets, 100, 3, 10), TargetPrefix(2, 10))
        self.assertEqual(mispredict_prefix(targets, 100, 1, 10), TargetPrefix(0, 0))
        self.assertEqual(mispredict_prefix(targets, 100, 3, 0), TargetPrefix(0, 0))
