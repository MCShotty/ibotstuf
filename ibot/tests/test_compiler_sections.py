import unittest

from ibot.reference.compiler_sections import CompilerSection, section_at
from ibot.reference.discovery_cache import DiscoveryRange, cached_layout, discovery_ranges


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

    def test_discovery_cache_keeps_tables_of_surviving_owners_in_list_order(self):
        rows = discovery_ranges({0x1200: 48, 0x1000: 16}, {
            0x1000: [(0x3008, 2), (0x3000, 8)], 0x1100: [(0x3010, 3)]})
        self.assertEqual(rows, ((0x1000, 16, True), (0x1200, 48, True),
                                (0x3008, 136, False), (0x3000, 160, False)))

    def test_first_table_ends_the_cached_function_prefix(self):
        rows = (DiscoveryRange(10, 32, True), DiscoveryRange(64, 160, False), DiscoveryRange(256, 20, True))
        self.assertEqual(cached_layout(rows, 4096), (((4106, 32),),
                         (CompilerSection.table(4160, 160), CompilerSection.table(4352, 20))))
