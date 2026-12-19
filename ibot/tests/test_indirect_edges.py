import hashlib
import json
from pathlib import Path
import struct
import unittest

from ibot.reference.indirect_edges import bind_unknown_jump_edges


EVIDENCE = Path(__file__).resolve().parents[1] / "evidence" / "intel-1.0.10072.1125"


class UnknownJumpEdgesTest(unittest.TestCase):
    def test_default_preserves_existing_edges_with_duplicates(self):
        existing = ((3, 9), (3, 9))
        self.assertEqual(bind_unknown_jump_edges(existing, [8, 3], [9, 2], 20), existing)

    def test_strict_appends_in_source_order_after_full_width_exclusion(self):
        high = 1 << 32
        got = bind_unknown_jump_edges([(3, 9)], [high + 3, 3, 3], [high + 9, 9, high + 9, 2], high + 9, strict=True)
        self.assertEqual(got, ((3, 9), (3, 2), (3, 9), (3, 2), (3, 9)))

    def test_compiled_function_edge_vectors_match_intels_recorded_bytes(self):
        tables = json.loads((EVIDENCE / "packaged-absolute-tables.json").read_text())
        evidence = json.loads((EVIDENCE / "packaged-unknown-edges.json").read_text())
        for result in evidence["results"]:
            with self.subTest(owner=result["owner"], base=result["image_base"], mode=result["mode"], targets=result["supplied_targets"]):
                owner = result["owner"]
                start = tables["ranges"][owner]["start_rva"]
                size = tables["ranges"][owner]["end_rva"] - start
                referenced = [t for t in tables["tables"] if t["owner"] == owner and t["references"]]
                jumps = [site["jump_rva"] - start for t in referenced for site in t["references"]]
                targets = [pc - start for t in referenced for pc in t["destinations"]] + [size] if result["supplied_targets"] else []
                self.assertEqual(len(set(targets)), result["supplied_targets"])
                vector = bind_unknown_jump_edges((), jumps, targets, size, strict=result["mode"] == "strict enabled")
                raw = b"".join(struct.pack("<2I", *pair) for pair in vector)
                self.assertEqual(len(vector), result["edges_appended"])
                self.assertEqual(hashlib.sha256(raw).hexdigest(), result["appended_pairs_sha256"])
