import unittest

from ibot.reference.direct_function_discovery import profiled_section_candidates


class SectionCandidates(unittest.TestCase):
    def test_strict_direct_calls_and_sampled_indirect_calls(self):
        extents = (0x100, 0x110)
        calls = ((0x112, 0x120), (0x117, 0x130))
        outgoing = {0x120: {}, 0x140: {0xf0, 0x150, 0x200, 0x201}}
        result = profiled_section_candidates(0x100, 0x200, extents, calls, (), [0x140], (), outgoing, strict=True)
        self.assertEqual(result, (0x100, 0x110, 0x120, 0x150, 0x200))
        self.assertEqual(profiled_section_candidates(0x100, 0x200, extents, calls, (), [0x140], (), None),
                         (0x100, 0x110, 0x120, 0x130))

    def test_shared_direct_and_sampled_jumps_require_two_outside_owners(self):
        entries = (0x100, 0x140, 0x180, 0x1c0)
        jumps = ((0x101, 0x190), (0x102, 0x193), (0x103, 0x18a), (0x104, 0x18a))
        profile = {0x142: {0x190}, 0x181: {0x193, 0x18a}}
        actual = profiled_section_candidates(0x100, 0x200, entries, (), jumps, (), profile, profile)
        self.assertEqual(actual, (0x100, 0x140, 0x180, 0x190, 0x193, 0x1c0))
