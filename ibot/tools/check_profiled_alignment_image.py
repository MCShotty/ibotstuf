"""Execute the emitted PE code on either side of the profiled block alignment threshold."""

import argparse
import hashlib
import json
from pathlib import Path

from .check_profiled_scalar_image import exercise, require_avx_host


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/profiled-alignment-image.json"


def check(receipt):
    require_avx_host()
    data = receipt.read_bytes()
    cases = json.loads(data)["cases"]
    comparisons, images = [], []
    for head_wait in (False, True):
        pair = {}
        for version, count in (("source", 45_000), ("output", 45_001)):
            row, = [case for case in cases if case["wait_pass"] and case["backedge_samples"] == count and
                    case["head_contains_wait"] == head_wait]
            assert row["emitted_waits"] and all(r["opcode"] == "pause" for r in row["emitted_waits"])
            pair[version] = row
        baseline, aligned = pair.values()
        assert baseline["source_text"] == aligned["source_text"] and baseline["code"] != aligned["code"]
        entries = [case["functions"]["caller"]["blocks"][0] for case in pair.values()]
        assert [head["selected"] for head in entries] == [False, True]
        comparison = dict(condition=4, retained=any(b["fragment"] for b in aligned["functions"]["caller"]["blocks"]))
        for version, row in pair.items():
            comparison[version + "_text"] = row["code"]
            for entry, suffix in (("caller", "_entry"), ("callee", "_callee_entry")):
                comparison[version + suffix] = row["functions"][entry]["blocks"][0]["offset"]
        comparisons.append(comparison)
        images.append(dict(head_contains_wait=head_wait, at_threshold=baseline["pe_sha256"],
                           above_threshold=aligned["pe_sha256"], caller_offsets=[b["offset"] for b in entries]))
    caller, callee = exercise(comparisons, False), exercise(comparisons, True)
    return dict(receipt_sha256=hashlib.sha256(data).hexdigest(), platform="Linux x86-64 AVX",
                compared_emitted_images=images, caller=caller, callee=callee,
                matched_entry_pairs=caller["matched_caller_executions"] + callee["matched_callee_executions"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--receipt", type=Path, default=RECEIPT)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(check(args.receipt), indent=2) + "\n")
