import unittest

from ibot.reference.jump_tables import AbsoluteJumpTable, RelativeJumpTable, absolute_dispatch_relocation, stage_jump_tables
from ibot.reference.translation_metadata import apply_runtime_relocations


class JumpTableTests(unittest.TestCase):
    def test_mixed_tables_preserve_width_order_and_prior_relocation_writes(self):
        tables = (AbsoluteJumpTable(0x2020, (0, 8, 0)), RelativeJumpTable(0x2030, (4,), True),
                  RelativeJumpTable(0x2010, (7,)))
        staged = stage_jump_tables(b"\xc3", tables)
        self.assertEqual(staged.table_offsets, ((0x2010, 8), (0x2020, 16), (0x2030, 40)))
        self.assertEqual(staged.data, bytes.fromhex("c30f1f8000000000") + bytes(4) + bytes.fromhex("0f1f4000") + bytes(28))
        self.assertEqual(staged.relocations, (
            (6, 1, 1, 7, 8, 8, 8), (0, 1, 1, 0, 16, 16, 0), (0, 1, 1, 8, 24, 24, 0),
            (0, 1, 1, 0, 32, 32, 0), (5, 1, 1, 4, 40, 40, 0),
        ))
        body = bytearray(staged.data)
        self.assertFalse(apply_runtime_relocations(body, staged.relocations, (), 0x400000, 0x406000))
        self.assertEqual(body, staged.data[:8] + b"\xff" * 4 + staged.data[12:])

    def test_symbolic_dispatch_uses_low_32_bits_of_compile_base_difference(self):
        row = absolute_dispatch_relocation(0x400000, 0x406000, 7, 3)
        self.assertEqual(row, (4, 1, 1, 0xFFFFA000, 7, 10, 0))
        code = bytes(7) + bytes.fromhex("ff24cd00000000")
        staged = stage_jump_tables(code, (AbsoluteJumpTable(0x2000, (0,)),), instruction_relocations=(row,))
        self.assertEqual(staged.relocations, (row, (0, 1, 1, 0, 16, 16, 0)))
        body = bytearray(staged.data)
        self.assertFalse(apply_runtime_relocations(body, staged.relocations, (), 0x400000, 0x406000))
        self.assertEqual(body, staged.data)
        self.assertEqual(absolute_dispatch_relocation(0x406000, 0x400000, 7, 3)[3], 0x6000)
