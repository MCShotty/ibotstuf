import unittest

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.inline_heap import InlineBlockHeap


class InlineBlockHeapTests(unittest.TestCase):
    def test_layout_order_and_right_child_ties(self):
        counts = {10: 0, 31: None, 40: UNKNOWN_COUNT}
        heap = InlineBlockHeap((40, 10, 31), counts)
        self.assertEqual(heap.slots, (31, 10, 40))
        self.assertEqual([heap.pop() for _ in range(3)], [31, 10, 40])
        self.assertEqual(counts[40], UNKNOWN_COUNT)

    def test_live_count_changes_take_effect_on_comparison(self):
        counts = {0: 7, 1: 4, 2: 4, 3: 1}
        heap = InlineBlockHeap((0, 1, 2, 3), counts)
        counts[3] = 1 << 63
        self.assertEqual(heap.pop(), 0)
        self.assertEqual(heap.slots, (3, 1, 2))

        counts[4] = 1 << 63
        heap.push(4)
        self.assertEqual(heap.slots, (3, 4, 2, 1))
        self.assertEqual([heap.pop() for _ in range(4)], [3, 4, 1, 2])

    def test_push_into_empty_queue(self):
        heap = InlineBlockHeap((), {1: 1})
        with self.assertRaises(IndexError):
            heap.pop()
        heap.push(1)
        self.assertEqual(heap.pop(), 1)
        self.assertEqual(len(heap), 0)
