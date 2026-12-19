import unittest

from ibot.reference.function_boundaries import reconcile_function_extent
from ibot.reference.direct_function_discovery import decoder_window


class FunctionBoundaryTest(unittest.TestCase):
    def test_first_decode_failure_limits_available_bytes(self):
        for end, failures, expected in (
                (16, (9, 17), (16, False)), (18, (9, 18), (18, True)),
                (30, (9, 17, 18), (17, False)), (30, (9, 18, 19), (18, True)),
                (30, (10, 12), (10, False)), (10, (), (10, False))):
            with self.subTest(end=end, failures=failures):
                self.assertEqual(decoder_window(10, end, failures), expected)

    def test_calling_function_between_exception_extents(self):
        extents = ((0x1000, 0x1010), (0x1100, 0x1110))
        for start, flag, entries, expected in (
                (0x1000, 1, extents, 0), (0x1040, 1, extents, 1), (0x1040, 0, extents, 0),
                (0x1040, 1, extents[:1], 0), (0x10f0, 0, extents, 0), (0x10f1, 0, extents, 1)):
            with self.subTest(start=start, flag=flag, entries=entries):
                result = reconcile_function_extent(start, 16, entries, None, call_flag=flag)
                self.assertEqual(result, (16, expected))

    def test_decoded_size_and_exclusion_are_independent(self):
        source = bytes.fromhex('90 90 e8 11 22 33 44 cc')
        extents = ((0, len(source)), (20, 25))

        def read(address, size):
            return source[address:address + size]

        for size, old, preserve, speculative, expected in (
                (7, 0, False, True, (7, 0)), (6, 0, False, False, (8, 0)),
                (10, 0, True, True, (10, 1)), (10, 2, False, False, (10, 2)),
                (8, 2, False, True, (8, 0))):
            with self.subTest(size=size, old=old, preserve=preserve):
                result = reconcile_function_extent(0, size, extents, read, call_flag=1, exclusion=old,
                                                   preserve_size=preserve, speculative=speculative)
                self.assertEqual(result, expected)
