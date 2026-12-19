import unittest

from ibot.reference.profile_records import U64_MAX, attach_sections


class SectionProfileTest(unittest.TestCase):
    def test_cross_section_records_and_unknown_misses(self):
        base = 0x140000000
        sections = ((base, 16), (base + 100, 8))
        branches = [(0, 0, 1, 101, 7, U64_MAX), (0, 0, 1, 101, 5, 2)]
        intervals = [(0, 0, 100, 102, 3), (0, 0, 1, 101, 6), (0, 0, 2, 3, 4)]
        outgoing, incoming, ordered = attach_sections(iter(branches), iter(intervals), (base,), 0, sections)
        self.assertEqual(outgoing, {base + 1: {base + 101: (24, 4)}})
        self.assertEqual(incoming, {base + 101: {base + 1: (24, 2)}})
        self.assertEqual(ordered, [(base + 1, base + 101, 6), (base + 2, base + 3, 4),
                                   (base + 100, base + 102, 3), (base + 1, base + 101, 6)])
        self.assertEqual(attach_sections(branches, intervals, (base,), 0, ()), ({}, {}, []))
