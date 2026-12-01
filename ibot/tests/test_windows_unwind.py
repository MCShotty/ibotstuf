import unittest

from ibot.reference.windows_unwind import remap_prologue_offsets


class PrologueOffsets(unittest.TestCase):
    def test_multi_slot_operands_and_handler_bytes(self):
        # PUSH, ALLOC_LARGE (both forms), SAVE_NONVOL/XMM128 (near/far), frame register and machine frame.
        for encoding in ("0a30", "0a011106", "0a1111063412", "0a341106", "0a3511063412",
                         "0a681106", "0a6911063412", "0a03", "0a1a"):
            with self.subTest(encoding=encoding):
                code = bytes.fromhex(encoding)
                count = len(code) // 2
                record = bytes((9, 10, count, 0x25)) + code + (b"\xaa\x55" if count & 1 else b"") + b"handler"
                expected = bytearray(record)
                expected[1] = expected[4] = 6
                self.assertEqual(remap_prologue_offsets(record, {0: 0, 4: 0, 10: 6, 420: 520}), expected)

    def test_distinct_operations_keep_their_source_boundaries(self):
        record = bytes.fromhex("0109020009420450")
        self.assertEqual(remap_prologue_offsets(record, {0: 0, 4: 2, 9: 8}), bytes.fromhex("0108020008420250"))

    def test_rejects_truncation_unmapped_offsets_and_overflow(self):
        for raw, ends in (("01040100", {0: 0, 4: 4}), ("010401000401abcd", {0: 0, 4: 4}),
                          ("0109010004420000", {0: 0, 9: 9}), ("01040000", {0: 0, 4: 256}),
                          ("01090000", {0: 0, 4: 5, 9: 4})):
            with self.subTest(raw=raw, ends=ends), self.assertRaises(ValueError):
                remap_prologue_offsets(bytes.fromhex(raw), ends)
