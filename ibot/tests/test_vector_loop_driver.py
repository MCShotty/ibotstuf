import unittest

from ibot.reference.vector_loop_driver import lower_surviving_loops


class VectorLoopDriverTests(unittest.TestCase):
    def test_plan_clears_follow_the_first_success(self):
        for successful, cleared in (({4, 8}, [4, 6, 8]), ({2}, [2, 4, 6, 8]), (set(), [])):
            visited, invalidated = [], []

            def lower(head):
                visited.append(head)
                return head in successful

            with self.subTest(successful=successful):
                changed = lower_surviving_loops((2, 4, 6, 8), lower, lambda: invalidated.append(visited[-1]))
                self.assertEqual(visited, [2, 4, 6, 8])
                self.assertEqual(invalidated, cleared)
                self.assertEqual(changed, bool(successful))
