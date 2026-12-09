"""Unit tests for Reconstruction 805 Mono miss writer, AMD64 UNWIND_INFO symbol indexer, and switch-table handoff."""

import json
from pathlib import Path
import struct
import unittest

from ibot.reference.pdata_unwind_index import (
    UNW_FLAG_CHAININFO,
    UWOP_ALLOC_LARGE,
    UWOP_ALLOC_SMALL,
    UWOP_PUSH_NONVOL,
    UWOP_SAVE_XMM128,
    build_pdata_symbol_index,
    parse_amd64_unwind_info,
    simulate_production_table_handoff,
)


EVIDENCE = Path(__file__).resolve().parents[1] / "evidence" / "intel-1.0.10072.1125"


class MonoMissWriterAndPdataIndexTests(unittest.TestCase):
    def test_mono_miss_promotion_receipt_verifies_both_native_writer_placements(self) -> None:
        receipt_path = EVIDENCE / "package-mono-miss-promotion.json"
        if not receipt_path.exists():
            return
        receipt = json.loads(receipt_path.read_bytes())
        self.assertEqual(receipt["dll_sha256"], "a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1")
        self.assertEqual(receipt["module_sha256"], "9fa3acd4d3a7e99f3c9123b98f47cae1449e82018171ed3557a1ef7c65fb96ed")
        self.assertEqual(receipt["result"]["selected_functions"], 601)
        self.assertEqual(receipt["result"]["linked_bytes"], 1503640)
        self.assertEqual(
            receipt["result"]["unlinked_sha256"],
            "7be3dc9d984afb17051f314ff4dd4beca8f3b625a9b1cfbb5e1fca16bbfe2c41",
        )
        expected_bases = {
            5368709120: "453c1e1f148c08345030bca96b4af53f34a4ff68057fa4bf2610354675aaa023",
            139637976727552: "e16ef3f86246f3f22b59199916478594d32cba9678b03296345ef91fb8c6d31c",
        }
        for placement in receipt["placements"]:
            want = expected_bases[placement["load_address"]]
            self.assertEqual(placement["independent_linked_sha256"], want)
            if receipt.get("original_linked_image_verified"):
                self.assertEqual(placement["original_linked_sha256"], want)

    def test_parse_amd64_unwind_info_decodes_prolog_allocations_and_chained_parent(self) -> None:
        buf = bytearray(256)
        # Root UNWIND_INFO at 0x20: version=1, flags=0, prolog=12, count=5 slots
        # Slot 0: UWOP_SAVE_XMM128 (info=6 -> XMM6, scaled offset=3 -> 48) -> 2 slots
        # Slot 2: UWOP_ALLOC_LARGE (info=0, units=16 -> 128 bytes) -> 2 slots
        # Slot 4: UWOP_PUSH_NONVOL (info=3 -> RBX) -> 1 slot
        struct.pack_into("<4B", buf, 0x20, 1, 12, 5, 0)
        struct.pack_into("<2BH", buf, 0x24, 12, (6 << 4) | UWOP_SAVE_XMM128, 3)
        struct.pack_into("<2BH", buf, 0x28, 8, (0 << 4) | UWOP_ALLOC_LARGE, 16)
        struct.pack_into("<2B", buf, 0x2C, 2, (3 << 4) | UWOP_PUSH_NONVOL)

        root = parse_amd64_unwind_info(buf, 0x20)
        self.assertEqual(root.version, 1)
        self.assertEqual(root.fixed_stack_alloc_bytes, 128)
        self.assertEqual(root.pushed_gpr_count, 1)
        self.assertEqual(root.saved_xmm_count, 1)
        self.assertIsNone(root.chained_parent_begin_rva)

        # Chained cold UNWIND_INFO at 0x60: version=1, flags=UNW_FLAG_CHAININFO (0x4 -> byte0 = 0x21), count=1
        # Slot 0: UWOP_ALLOC_SMALL (info=4 -> 40 bytes), 1 pad slot, then parent RUNTIME_FUNCTION (0x1000, 0x1080, 0x20)
        struct.pack_into("<4B", buf, 0x60, (UNW_FLAG_CHAININFO << 3) | 1, 4, 1, 0)
        struct.pack_into("<2B2x3I", buf, 0x64, 4, (4 << 4) | UWOP_ALLOC_SMALL, 0x1000, 0x1080, 0x20)

        cold = parse_amd64_unwind_info(buf, 0x60)
        self.assertEqual(cold.flags, UNW_FLAG_CHAININFO)
        self.assertEqual(cold.fixed_stack_alloc_bytes, 40)
        self.assertEqual(cold.chained_parent_begin_rva, 0x1000)

    def test_build_pdata_symbol_index_produces_deterministic_digest(self) -> None:
        image = bytearray(0x2360000)
        # Two synthetic .pdata entries in zone 0 (0x1000..0x537f0) and zone 7 (0x275000..0x3b4000)
        struct.pack_into("<4B", image, 0x1753100, 1, 4, 1, 0)
        struct.pack_into("<2B", image, 0x1753104, 4, (4 << 4) | UWOP_ALLOC_SMALL)
        struct.pack_into("<4B", image, 0x1753120, 0x21, 0, 0, 0)
        struct.pack_into("<3I", image, 0x1753124, 0x275100, 0x275180, 0x1753100)

        pdata_lo = 0x2256000
        struct.pack_into("<3I", image, pdata_lo, 0x1100, 0x1140, 0x1753100)
        struct.pack_into("<3I", image, pdata_lo + 12, 0x275200, 0x275240, 0x1753120)

        records_a, sha_a = build_pdata_symbol_index(
            image,
            0x180000000,
            pdata_range=(pdata_lo, pdata_lo + 24),
            text_range=(0x1000, 0x1752516),
            rdata_range=(0x1753000, 0x1754000),
            exports_by_rva={0x1100: "SyntheticExport"},
        )
        records_b, sha_b = build_pdata_symbol_index(
            image,
            0x180000000,
            pdata_range=(pdata_lo, pdata_lo + 24),
            text_range=(0x1000, 0x1752516),
            rdata_range=(0x1753000, 0x1754000),
            exports_by_rva={0x1100: "SyntheticExport"},
        )
        self.assertEqual(sha_a, sha_b)
        self.assertEqual(len(records_a), 2)
        self.assertEqual(records_a[0].export_name, "SyntheticExport")
        self.assertFalse(records_a[0].is_chained)
        self.assertTrue(records_a[1].is_chained)
        self.assertEqual(records_a[1].unwind.chained_parent_begin_rva, 0x275100)

    def test_production_switch_table_handoff_accepts_pic_and_rejects_surviving_absolute_table(self) -> None:
        buf = bytearray(64)
        # PIC 32-bit relative switch table uses kind == 6 layout rows -> accepted by 0xe1ba0
        pic_rows = ((6, 0, 0, 0x24, 0, 0x10, 0x10), (6, 0, 0, 0x2C, 0, 0x14, 0x10))
        pic_outcome = simulate_production_table_handoff(
            buf, pic_rows, (), 0x140000000, 0x140010000, metadata_flag_0x58=0
        )
        self.assertFalse(pic_outcome.has_kind0_layout_rows)
        self.assertTrue(pic_outcome.relocator_accepted)
        self.assertTrue(pic_outcome.runtime_reaches_thunk_install)
        self.assertEqual(pic_outcome.static_status, "appended")

        # Surviving 8-byte absolute switch table emits kind == 0 into layout_rows (meta + 0xf0) -> rejected by 0xe1ba0
        abs_rows = ((0, 0, 0, 0x1040, 0, 0x20, 0),)
        abs_outcome = simulate_production_table_handoff(
            buf, abs_rows, (), 0x140000000, 0x140010000, metadata_flag_0x58=0
        )
        self.assertTrue(abs_outcome.has_kind0_layout_rows)
        self.assertFalse(abs_outcome.relocator_accepted)
        self.assertFalse(abs_outcome.runtime_reaches_thunk_install)
        self.assertEqual(abs_outcome.static_status, "fixups_rejected")


if __name__ == "__main__":
    unittest.main()
