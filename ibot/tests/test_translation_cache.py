import unittest

from ibot.reference.translation_cache import eligible_cached_header
from ibot.reference.translation_metadata import TranslationFile


class TranslationCacheTests(unittest.TestCase):
    build = (b"1125\0\0\0\0", b"b406088059895db4")
    identity = (1, bytes(range(20)))
    labels = (b"previous trace", b"module label")
    header = TranslationFile(160, 1, 3, *build, 1, *identity, labels, b"x")

    def test_only_empty_first_lookup_string_is_optional(self):
        for labels, expected in ((self.labels, True), ((b"", self.labels[1]), True),
                                 ((b"previous", self.labels[1]), False), ((self.labels[0], b""), False)):
            with self.subTest(labels=labels):
                self.assertEqual(eligible_cached_header(self.header, (4, 0), self.identity, labels, self.build), expected)
        empty = self.header._replace(strings=(b"", b""))
        self.assertTrue(eligible_cached_header(empty, (4, 0), self.identity, (b"", b""), self.build))
        self.assertFalse(eligible_cached_header(empty, (4, 0), self.identity, (b"trace", b""), self.build))

    def test_stale_build_option_only_affects_build_comparison(self):
        stale = self.header._replace(build=b"1124\0\0\0\0")
        self.assertFalse(eligible_cached_header(stale, (4, 0), self.identity, self.labels, self.build))
        for version, identity, flags, expected in (
                ((4, 0), self.identity, 0x80, True), ((4, 1), self.identity, 1, False),
                ((4, 0), (2, self.identity[1]), 1, False), ((4, 0), (1, bytes(20)), 1, False),
                ((4, 0), self.identity, 0, False), ((4, 0), self.identity, 0x101, False)):
            with self.subTest(version=version, identity=identity, flags=flags):
                header = stale._replace(header_flags=flags)
                self.assertEqual(eligible_cached_header(header, version, identity, self.labels, None), expected)
