import unittest

from ibot.reference.jump_tables import (
    AbsoluteJumpTable, JumpTableSymbol, RelativeCodeFixup, RelativeJumpTable, absolute_dispatch_relocation,
    append_promotion_target_slots, stage_jump_tables,
)
from ibot.reference.translation_metadata import apply_runtime_relocations


class JumpTableTests(unittest.TestCase):
    def test_unbound_relative_slot_keeps_its_position_next_to_a_bound_zero_offset(self):
        for image_relative in (False, True):
            with self.subTest(image_relative=image_relative):
                table = RelativeJumpTable(0x2000, (None, 0, None, 12, None), image_relative)
                staged = stage_jump_tables(bytes(8), (table,))
                self.assertEqual(staged.table_offsets, ((0x2000, 8),))
                self.assertEqual(staged.data, bytes(28))
                kind, anchor = (5, 0) if image_relative else (6, 8)
                self.assertEqual(staged.relocations, ((kind, 1, 1, 0, 12, 12, anchor),
                                                      (kind, 1, 1, 12, 20, 20, anchor)))
                output = bytearray(staged.data)
                self.assertTrue(apply_runtime_relocations(output, staged.relocations, (), 0, 0x100))
                expected = (0, 0x100, 0, 0x10c, 0) if image_relative else (0, -8, 0, 4, 0)
                self.assertEqual(output[8:], b"".join(i.to_bytes(4, "little", signed=True) for i in expected))

    def test_promotion_slots_follow_relative_table_and_remain_zero_in_appended_bytes(self):
        table = stage_jump_tables(b"\xc3", (RelativeJumpTable(0x2000, (3,)),))
        staged = append_promotion_target_slots(table, (4, 2))
        self.assertEqual(staged.table_offsets, table.table_offsets)
        self.assertEqual(staged.data, table.data + bytes.fromhex("0f1f4000") + bytes(16))
        self.assertEqual(staged.relocations[len(table.relocations):], ((0, 1, 1, 4, 16, 16, 0), (0, 1, 1, 2, 24, 24, 0)))
        bypassed = append_promotion_target_slots(table, (4, 2), relocation_flag=True)
        self.assertEqual(bypassed.data, staged.data)
        self.assertEqual(bypassed.relocations, table.relocations)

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

    def test_local_branch_and_table_symbol_bind_after_alignment(self):
        code = bytes.fromhex("0f85ffffffff 488d05ffffffff c3")
        tables = (RelativeJumpTable(0x2000, (6,)), RelativeJumpTable(0x1000, (0,)))
        fixups = (RelativeCodeFixup(0, 2, 4, 13), RelativeCodeFixup(6, 3, 4, JumpTableSymbol(0x2000)))
        staged = stage_jump_tables(code, iter(tables), instruction_relocations=iter(fixups))
        self.assertEqual(staged.table_offsets, ((0x1000, 16), (0x2000, 24)))
        self.assertEqual(staged.relocations[:2], ((1, 1, 1, 13, 0, 2, 4), (1, 1, 1, 24, 6, 9, 4)))
        self.assertEqual(staged.data[:14], bytes.fromhex("0f8500000000 488d0500000000 c3"))
        result = bytearray(staged.data)
        self.assertTrue(apply_runtime_relocations(result, staged.relocations, (), 0, 0x6000))
        self.assertEqual(result[:14], bytes.fromhex("0f8507000000 488d050b000000 c3"))

    def test_unbound_table_and_invalid_code_fields(self):
        code = b"\x75\0"
        with self.assertRaisesRegex(ValueError, "unbound jump table"):
            stage_jump_tables(code, (), instruction_relocations=(RelativeCodeFixup(0, 1, 1, JumpTableSymbol(9)),))
        for fixup in (RelativeCodeFixup(0, 1, 4, 0), RelativeCodeFixup(0, 0, 2, 0), RelativeCodeFixup(-1, 1, 1, 0)):
            with self.subTest(fixup=fixup), self.assertRaisesRegex(ValueError, "displacement field"):
                stage_jump_tables(code, (), instruction_relocations=(fixup,))
