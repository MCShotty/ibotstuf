"""Unit tests for clean-room ESIF apo.config LZMA_ALONE segment scanner and JSON policy summarizer."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from ibot.tools.decode_apo_config import (
    CANONICAL_APO_CONFIG_SEGMENT_COUNT,
    CANONICAL_APO_CONFIG_SHA256,
    CANONICAL_APO_CONFIG_SIZE,
    compress_lzma_alone_segment,
    scan_apo_config_segments,
    summarize_apo_segments,
)


def _build_synthetic_apo_container() -> bytes:
    """Assemble a synthetic ESIF binary container holding 3 LZMA_ALONE JSON segments with framing headers."""
    seg1 = {
        "SegmentName": "ArrowLake_Standard_Desktop",
        "CPUID": ["0xC066", "0xC06A"],
        "Processors": ["Intel(R) Core Ultra 9 285K", "Intel(R) Core Ultra 7 265K"],
        "IBTSupported": False,
        "IBTDefaultEnabled": False,
        "Applications": [{"Executable": "Cyberpunk2077.exe"}],
    }
    seg2 = {
        "SegmentName": "ArrowLake_Refresh_Plus_Segment05",
        "CPUID": ["0xC066", "0xC06A"],
        "Processors": [
            "Intel(R) Core Ultra 5 250K Plus",
            "Intel(R) Core Ultra 7 270K Plus",
            "Intel(R) Core Ultra 9 290K Plus",
        ],
        "IBTSupported": True,
        "IBTDefaultEnabled": False,
        "PrefetcherProfile": [{"RegisterIndex": idx, "Value": 0x100 + idx} for idx in range(16)],
        "Applications": [
            {"Executable": "Cyberpunk2077.exe", "PinnedThreadAffinity": "0x00FF"},
            {
                "Executable": "SOTTR.exe",
                "RdtCatTuningParameters": {
                    "CriticalThreadsL3Percent": 75,
                    "BackgroundThreadsL3Percent": 25,
                    "Clos0Mask": "0x7FF",
                    "Clos1Mask": "0x800",
                },
            },
        ],
    }
    seg3 = {
        "SegmentName": "PantherLake_H_Segment09",
        "CPUID": ["0xC06C", "0xC06D"],
        "Processors": ["Intel(R) Core Ultra 9 386H", "Intel(R) Core Ultra 7 356H"],
        "IBTSupported": True,
        "IBTDefaultEnabled": False,
        "Applications": [
            {"Executable": "Cyberpunk2077.exe"},
            {"Executable": "Remnant2-Win64-Shipping.exe"},
        ],
    }

    # Mix explicit <Q uncompressed-size headers (ESIF / IpfDecompress style) and streamed 0xFFFF..FF headers
    c1 = compress_lzma_alone_segment(seg1, explicit_uncompressed_size=True)
    c2 = compress_lzma_alone_segment(seg2, explicit_uncompressed_size=True)
    c3 = compress_lzma_alone_segment(seg3, explicit_uncompressed_size=False)

    buf = bytearray(b"ESIF_APO_CFG\x01\x00\x00\x00")
    for idx, chunk in enumerate((c1, c2, c3), start=1):
        buf.extend(struct.pack("<2I", idx, len(chunk)))
        buf.extend(chunk)
    buf.extend(b"\x00" * 16)
    return bytes(buf)


class DecodeApoConfigTests(unittest.TestCase):
    def test_canonical_constants_match_ippp_26_08_100_3(self) -> None:
        self.assertEqual(CANONICAL_APO_CONFIG_SHA256, "5775fc9e150983e812bfd895d1efba3a6363bef49ab80ce63a14fe43bf268757")
        self.assertEqual(CANONICAL_APO_CONFIG_SIZE, 25_735)
        self.assertEqual(CANONICAL_APO_CONFIG_SEGMENT_COUNT, 21)

    def test_scan_and_summarize_synthetic_esif_lzma_alone_container(self) -> None:
        container = _build_synthetic_apo_container()
        segments = scan_apo_config_segments(container)
        self.assertEqual(len(segments), 3)

        summary = summarize_apo_segments(segments, source_bytes=container)
        self.assertEqual(summary["segment_count"], 3)
        self.assertEqual(summary["ibt_supported_segments"], [2, 3])
        self.assertFalse(summary["matches_canonical_ippp_26_08_100_3"])
        self.assertEqual(
            summary["unique_game_executables"],
            ["Cyberpunk2077.exe", "Remnant2-Win64-Shipping.exe", "SOTTR.exe"],
        )

        # Verify canceled desktop Core Ultra 9 290K Plus fossil detection in Segment 2
        fossils = summary["canceled_sku_forensic_hits"]
        self.assertEqual(len(fossils), 1)
        self.assertEqual(fossils[0]["segment_index"], 2)
        self.assertTrue(fossils[0]["ibt_supported"])
        self.assertTrue(any("290K Plus" in sku for sku in fossils[0]["matched_skus"]))

        seg_rows = summary["segments"]
        # Segment 1: non-Plus Arrow Lake (IBTSupported = False)
        self.assertFalse(seg_rows[0]["ibt_supported"])
        self.assertFalse(seg_rows[0]["ibt_default_enabled"])

        # Segment 2: 16 prefetcher registers (0..15) + RDT L3 CAT on SOTTR.exe
        self.assertTrue(seg_rows[1]["ibt_supported"])
        self.assertFalse(seg_rows[1]["ibt_default_enabled"])
        self.assertEqual(seg_rows[1]["prefetcher_register_indices"], list(range(16)))
        self.assertTrue(seg_rows[1]["has_rdt_l3_cat_policy"])

    def test_cli_execution_writes_summary_json_and_dumped_segments(self) -> None:
        container = _build_synthetic_apo_container()
        repo_root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory(prefix="apo_cfg_test_") as tmp_str:
            tmp = Path(tmp_str)
            cfg_path = tmp / "apo.config"
            out_json = tmp / "summary.json"
            dump_dir = tmp / "segments"
            cfg_path.write_bytes(container)

            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "ibot.tools.decode_apo_config",
                    str(cfg_path),
                    "--out",
                    str(out_json),
                    "--dump-dir",
                    str(dump_dir),
                ],
                cwd=repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertTrue(out_json.is_file())
            parsed = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed["segment_count"], 3)
            self.assertTrue((dump_dir / "segment_01.json").is_file())
            self.assertTrue((dump_dir / "segment_02.json").is_file())
            self.assertTrue((dump_dir / "segment_03.json").is_file())


if __name__ == "__main__":
    unittest.main()
