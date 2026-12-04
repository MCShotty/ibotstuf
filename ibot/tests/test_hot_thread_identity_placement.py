from itertools import repeat
import unittest

from ibot.reference.hot_thread_identity_placement import IdentityPlacementState, automatic_identity_placement


class HotThreadIdentityPlacementTests(unittest.TestCase):
    def test_departure_clears_shared_mask_but_preserves_the_surviving_binding(self):
        previous = IdentityPlacementState(0xC, ((41, 8), (51, 4), (61, 8), (73, 8)))
        update = automatic_identity_placement(previous, (51, 73), (73, 51, 61, 41), 0xFF, 0xC, iter(()), exclusive=True)
        self.assertEqual(update.state, IdentityPlacementState(4, ((51, 4), (73, 8))))
        self.assertEqual(update.requests, ((51, 4), (73, 8), (61, 0xFB), (41, 0xFB)))

    def test_retry_limit_falls_back_when_allowed_performance_mask_is_empty(self):
        previous = IdentityPlacementState(0xC, ((41, 8), (51, 4)))
        update = automatic_identity_placement(previous, (41, 51, 61), (41, 51, 61, 71), 3, 0xC,
                                              repeat(0, 64), exclusive=True)
        self.assertEqual(update.chooser_attempts, ((61, 64),))
        self.assertEqual(update.fallback_threads, (61,))
        self.assertEqual(update.state, IdentityPlacementState(0xE, ((41, 8), (51, 4), (61, 2))))
        self.assertEqual(update.opened, (41, 51, 61, 71))
        self.assertEqual(update.requests, ((61, 2), (71, 1)))
