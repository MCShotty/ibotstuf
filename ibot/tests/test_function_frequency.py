import unittest

from ibot.reference.function_frequency import DEFAULT_EXE_FREQUENCY, exe_frequency_threshold


class ExecutableFrequencyTest(unittest.TestCase):
    def test_signed_dword_is_compared_as_unsigned_qword(self):
        for frequency, threshold in (
            (0, 0),
            (DEFAULT_EXE_FREQUENCY, 20),
            (0x7fffffff, 0x7fffffff),
            (0x80000000, 0xffffffff80000000),
            (0x80000001, 0xffffffff80000001),
            (0xffffffff, 0xffffffffffffffff),
        ):
            with self.subTest(frequency=frequency):
                self.assertEqual(exe_frequency_threshold(frequency), threshold)

    def test_only_the_configured_dword_is_used(self):
        self.assertEqual(exe_frequency_threshold(-1), 0xffffffffffffffff)
        self.assertEqual(exe_frequency_threshold(0x100000014), 20)
