import struct
import unittest

from ibot.reference.translation_metadata import apply_runtime_relocations
from ibot.reference.windows_unwind import append_fragment_unwind, append_gs_handler_trampoline, remap_prologue_offsets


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


class FragmentRecords(unittest.TestCase):
    def test_disabling_exception_output_skips_its_alignment_padding(self):
        for size in (4, 5, 6, 7):
            code = b'\x90' * size
            layout = {1: ((0, size), None)}
            with self.subTest(size=size):
                skipped = append_fragment_unwind(code, layout, {1: bytes.fromhex('01000000')}, {}, enabled=False)
                self.assertEqual(skipped.payload, code)
                self.assertEqual(skipped.word_offsets, ())
                self.assertEqual(skipped.metadata_ranges, ((0, 0, 0, 0),))
                self.assertEqual(append_fragment_unwind(code, layout, {}, {}).payload, code + bytes(-size % 4))

    def test_version_two_epilogue_slots_are_copied_into_the_hot_record(self):
        record = bytes.fromhex("020103000216000601700000")
        result = append_fragment_unwind(bytes(32), {1: ((0, 16), (16, 32))}, {1: record}, {})
        self.assertEqual(result.payload[32:48], struct.pack("<4I", 16, 32, 44, 0x21))
        self.assertEqual(result.payload[48:], struct.pack("<3I", 0, 16, 60) + record)
        self.assertEqual(result.word_offsets, (32, 36, 40, 48, 52, 56))

    def test_first_use_handler_fixups_for_every_pointer_alignment(self):
        for length in range(8):
            with self.subTest(length=length):
                pair = append_gs_handler_trampoline(b"\xcc" * length, 0x2450)
                self.assertEqual(pair.entry_offset, length)
                self.assertEqual(pair.pointer_offset, (length + 13) & -8)
                for static in (False, True):
                    body = bytearray(pair.payload)
                    source = 0 if static else 0x140000000
                    self.assertTrue(apply_runtime_relocations(body, [pair.jump_relocation], [pair.pointer_relocation],
                                                             source, source + 0x8000, static=static))
                    if static:
                        self.assertEqual(body[length:length + 6], b"\xe9" + struct.pack("<i", 0x2450 - 0x8000 - length - 5) + b"\x90")
                    else:
                        self.assertEqual(body[length:length + 6], b"\xff\x25" + struct.pack("<i", pair.pointer_offset - length - 6))
                        self.assertEqual(struct.unpack_from("<Q", body, pair.pointer_offset), (source + 0x2450,))

    def test_cold_chain_embeds_the_hot_row_and_rebases_an_earlier_handler(self):
        code = bytes(13)
        header = bytes.fromhex("1904020004340100")
        gs = header + struct.pack("<4I", 0x42, 8, 0x1234, 0x5678)
        layout = {10: ((0, 5), (9, 13)), 20: ((5, 9), None)}
        result = append_fragment_unwind(code, layout, {10: gs}, {10: 0x42 - 0x1000})
        self.assertEqual(result.metadata_ranges, ((32, 68, 16, 32), (0, 0, 0, 0)))
        self.assertEqual(struct.unpack_from("<4I", result.payload, 16), (9, 13, 28, 0x21))
        self.assertEqual(struct.unpack_from("<3I", result.payload, 32), (0, 5, 44))
        self.assertEqual(result.payload[44:52], header)
        self.assertEqual(struct.unpack_from("<4I", result.payload, 52), (0xfffff042, 8, 0x1234, 0x5678))
        self.assertEqual(result.word_offsets, (16, 20, 24, 32, 36, 40, 52))
