import unittest

from ibot.reference.vector_register_regions import number_register_blocks, preservation_regions, register_block_visits


class RegisterRegionTest(unittest.TestCase):
    def test_waiting_self_loop_and_unreachable_predecessor(self):
        edges = ((1, 2), (1, 3), (3,), (), (2,))
        visits = register_block_visits(edges, (0, 2, 3, 1), {0})
        self.assertEqual(visits, ((0, True), (1, False), (2, True), (1, True), (3, True)))

    def test_entry_with_predecessors_and_empty_block(self):
        visits = register_block_visits(((1,), (0,)), (1, 0), {0, 1})
        self.assertEqual(visits, ((1, True), (0, True)))
        self.assertEqual(number_register_blocks((1, 0, 2), {0: 0, 1: 2, 2: 1}), {1: (0, 16), 0: (24, 24), 2: (32, 40)})

    def test_preservation_suffix_is_last_even_when_it_overlaps_a_full_range(self):
        bounds = {0: (0, 32), 1: (40, 48), 2: (56, 64), 3: (72, 96), 4: (104, 112)}
        edges = ((1,), (), (), (), ())
        reads = ((), (-1, 2**64 - 1, 399), (400,), (408,))
        self.assertEqual(preservation_regions(bounds, edges, 0, 2, 3, (0, 4, 4), reads),
                         ((0, 32), (40, 48), (56, 64), (72, 96), (104, 112), (104, 112), (16, 32)))
        self.assertEqual(preservation_regions(bounds, edges, 0, 2, 3, (4,), ((399,),)),
                         ((0, 32), (40, 48), (56, 64), (72, 96)))
