import unittest

from ibot.reference.compiler_sections import CompilerSection, section_at


class CompilerSectionsTest(unittest.TestCase):
    def test_inner_range_controls_lookup_until_next_start(self):
        code = CompilerSection.code('.text', 0x1000, 0x1000)
        table = CompilerSection.table(0x1100, 20)
        empty = CompilerSection.table(0x1900, 0)
        ordered = (code, table, empty)
        addresses = (0xfff, 0x1000, 0x10ff, 0x1100, 0x1113, 0x1114, 0x18ff, 0x1900, 0x1901)
        self.assertEqual([section_at(ordered, a) for a in addresses],
                         [None, code, code, table, table, None, None, empty, None])

    def test_decoded_table_padding_uses_slot_width(self):
        for kind, size in ((0, 152), (1, 304), (2, 152)):
            with self.subTest(kind=kind):
                self.assertEqual(CompilerSection.decoded_table(4096, 6, kind),
                                 CompilerSection('HWPGO_JUMP_TABLE/4096', 4096, size, 1, 3))
