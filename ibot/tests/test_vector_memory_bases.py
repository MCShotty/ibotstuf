import unittest

from ibot.reference.vector_memory_bases import invariant_base, reaching_base_writes


class MemoryBaseTests(unittest.TestCase):
    def test_entry_and_backedge_see_different_parts_of_the_same_block(self):
        sites = reaching_base_writes(((0,),), ((5,),), 0, 2)
        self.assertEqual(sites, {None, (0, 5)})
        self.assertFalse(invariant_base(sites, {0}))
        self.assertEqual(reaching_base_writes(((0,),), ((1, 5),), 0, 2), {(0, 1)})

    def test_unmodified_cycle_reaches_both_preheaders(self):
        edges = ((), (0,), (0,), (1, 2, 4), (3,))
        sites = reaching_base_writes(edges, ((), (0, 2), (), (), ()), 4, 0)
        self.assertEqual(sites, {None, (1, 2)})
        self.assertTrue(invariant_base(sites, {3, 4}))
