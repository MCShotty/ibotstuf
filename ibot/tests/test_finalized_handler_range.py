import struct
import unittest
from unittest.mock import patch

from ibot.reference.x86_relaxation import x86_nop_padding
from ibot.tools.mono_finalized_image import FinalBlock, reconstruct


class FinalHandlerRange(unittest.TestCase):
    def test_last_fragment_ends_at_the_aligned_pointer(self):
        function, handler = 0x1000, 0x2000
        header = bytes((9, 0, 0, 0)) + struct.pack('<4I', handler, 0x20, 0, 0)
        discovery = dict(retained_table_jumps=(), tables_after_frequency=())
        seen = set()
        with patch('ibot.tools.mono_finalized_image.source_unwind', return_value=({function: header}, {function: handler})):
            for split in (False, True):
                for width in range(1, 9):
                    with self.subTest(split=split, width=width):
                        blocks = [FinalBlock(0, 0, 1, 0, (0,))]
                        if split:
                            blocks.append(FinalBlock(width, 1, 1, 0, (1,)))
                        data, _, ranges, _, stats = reconstruct(None, {function: blocks}, (function,),
                                                                (b'\x90' * width, b'\xc3'), discovery)
                        jump = width + int(split)
                        pad = -(jump + 6) % 8
                        pointer = jump + 6 + pad
                        seen.add(pad)
                        self.assertEqual(stats['handler_slots'], [(handler, jump, pointer)])
                        self.assertEqual(stats['table_bytes'], 0)
                        self.assertEqual(stats['table_padding_bytes'], 0)
                        self.assertEqual(ranges[function][int(split)][1], pointer)
                        hot, _, cold, _ = data.metadata_ranges[0]
                        record = cold if split else hot
                        self.assertEqual(struct.unpack_from('<I', data.payload, record + 4), (pointer,))
                        self.assertEqual(data.payload[jump+6:pointer], x86_nop_padding(pad, 2, 0))
        self.assertEqual(seen, set(range(8)))
