import unittest

from ibot.reference.decoded_profile_counts import CountBlock, expand_decoded_ranges
from ibot.reference.profile_records import U64_MAX


class DecodedProfileCountsTest(unittest.TestCase):
    def test_incomplete_ranges_discard_the_whole_path(self):
        blocks = (
            CountBlock(0x100, 0x104, 0x102, (0x104,), 0),
            CountBlock(0x104, 0x108, 0x106, (0x108, 0x110), 1),
            CountBlock(0x108, 0x10C, 0x10A, (), 7),
            CountBlock(0x110, 0x114, 0x112, (), 0),
        )
        branches = {(0x102, 0x104): U64_MAX, (0x106, 0x110): 3}
        ranges = ((0x101, 0x109, 2), (0x101, 0x112, 100), (0x10E, 0x112, 100))
        committed, edges, counts = expand_decoded_ranges(blocks, branches, ranges)
        self.assertEqual(committed, ((0x102, 0x104, 2), (0x106, 0x108, 2)))
        self.assertEqual(edges, ((1,), (2, 3), (), ()))
        self.assertEqual(counts, (1, 5, 7, 3))
