import unittest

from ibot.reference.hot_thread_affinity import (
    ConfiguredPins, automatic_thread_placement, choose_identity_mask, configured_pins, group_affinity_request,
    legacy_affinity_request, pin_is_active,
)


class HotThreadAffinityTests(unittest.TestCase):
    def test_configured_pairs_keep_the_even_bits_before_counting_seats(self):
        self.assertEqual(configured_pins(0, True), ConfiguredPins(0, 4, True, True))
        self.assertEqual(configured_pins(0x22, True), ConfiguredPins(0, 4, False, False))
        self.assertEqual(configured_pins(0x80000005, True), ConfiguredPins(0xF, 2, False, True))

    def test_identity_binding_reuses_mask_and_keeps_last_collision_on_exhaustion(self):
        self.assertEqual(choose_identity_mask(8, 0xF, {8: 0}, True), 0)
        self.assertEqual(choose_identity_mask(8, 0xF, {1: 1}, True), 3)
        self.assertEqual(choose_identity_mask(8, 0xF, {1: 3, 2: 12}, True), 12)
        self.assertEqual(choose_identity_mask(8, 0x5, {}, True), 2)

    def test_group_and_legacy_exclusive_requests_have_distinct_mask_rules(self):
        self.assertEqual(legacy_affinity_request(1, 0xF, 3, 3, active=False, exclusive=True, thread_id=4), 12)
        self.assertEqual(group_affinity_request(1, 0xF, 3, 3, active=False, exclusive=True), 0)
        self.assertTrue(pin_is_active(4, ((4, 2, 1),)))
        self.assertFalse(pin_is_active(0, ((0, 1, 1),)))

    def test_active_legacy_request_uses_identity_or_performance_mask(self):
        settings = dict(active=True, exclusive=False, thread_id=8)
        self.assertEqual(legacy_affinity_request(1, 0xF, 3, 12, **settings), 3)
        self.assertEqual(legacy_affinity_request(1, 0xF, 3, 12, identities={}, **settings), 12)
        self.assertEqual(legacy_affinity_request(1, 0xF, 3, 12, identities={8: 4}, **settings), 4)
        self.assertIsNone(legacy_affinity_request(1, 0xF, 3, 12, identities={8: 16}, **settings))

    def test_empty_hot_set_restores_all_ranked_threads_in_score_order(self):
        for previous in ((17, 73), ()):
            placement = automatic_thread_placement(previous, 0x8100, (), (73, 17, 51), 0x3E, 0xFFFF, iter(()))
            self.assertEqual(placement.mask, 0)
            self.assertIsNone(placement.chooser_seats)
            self.assertEqual(placement.opened, (73, 17, 51))
            self.assertEqual(placement.requests, ((73, 0x3E), (17, 0x3E), (51, 0x3E)))
        unranked = automatic_thread_placement((17, 73), 0x8100, (), (), 0x3E, 0xFFFF, iter(()))
        self.assertEqual(unranked.requests, ())

    def test_same_size_hot_set_keeps_mask_outside_process_affinity(self):
        placement = automatic_thread_placement((51, 73), 0x8100, (17, 73), (73, 17, 51), 0x3E, 0xFFFF, iter(()))
        self.assertEqual(placement.mask, 0x8100)
        self.assertIsNone(placement.chooser_seats)
        self.assertEqual(placement.opened, (17, 73, 51))
        self.assertEqual(placement.requests, ((51, 0x3E),))

    def test_zero_process_mask_skips_affinity_calls_for_retired_and_ranked_threads(self):
        release = automatic_thread_placement((51, 73), 0x8100, (17, 73), (73, 17, 51), 0, 0xFFFF, iter(()))
        empty = automatic_thread_placement((17, 73), 0x8100, (), (73, 17, 51), 0, 0xFFFF, iter(()))
        self.assertEqual(release.opened, (17, 73, 51))
        self.assertEqual(empty.opened, (73, 17, 51))
        self.assertEqual(release.requests, empty.requests)
        self.assertEqual(empty.requests, ())
