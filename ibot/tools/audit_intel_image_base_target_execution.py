"""Execute target-address guards with an image-base-relative PIC table load."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile

from .audit_intel_bound_pic_execution import BoundTargetExecution
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_selection import DecodedJumpSelection
from .audit_intel_decoded_jump_tables import REGISTER_SETS, TARGET_PATTERNS, DecodedJumpTables
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pic_absolute_address import NativeAnnotatedJumpGuards
from .audit_intel_pic_index_execution import TABLE_RVA
from .audit_intel_promotion_guard_execution import STATIC_RVA


class ImageBaseTargetExecution(BoundTargetExecution):
    guards_class = NativeAnnotatedJumpGuards


def compare(image):
    execution = ImageBaseTargetExecution(image)
    execution.register_probe.check_option_gates()
    placements = (STATIC_RVA, STATIC_RVA + 0x5000)

    def selected(transfer, index, count, targets, ranking, chosen, by_target, rows, original):
        if by_target:
            for placement in placements:
                execution.replay(transfer, index, count, targets, ranking, chosen, by_target, rows, original,
                                 translated_rva=placement)

    selection = DecodedJumpSelection(image, on_selection=selected)

    def bound(transfer, symbols, edges, index, rows, original):
        assert rows[1][3][4][0] == SYMBOL
        execution.bind_table(symbols, edges, TABLE_RVA)
        selection.replay(transfer, symbols, edges, index, rows, original)

    labels = DecodedJumpLabels(image, on_binding=bound)
    discovery = DecodedJumpTables(image, on_discovery=labels.replay)
    for registers, swapped, wide, self_defined, prefix, targets in product(
        REGISTER_SETS[:2], (False, True), (False, True), (False, True), (0, 9), TARGET_PATTERNS,
    ):
        discovery.replay(registers, swapped, wide, self_defined, TABLE_RVA, prefix, targets)
    totals = execution.totals
    assert totals["native_table_blocks"] == totals["translations"] == 2 * len(placements) * selection.totals["by_target_accepts"]
    assert totals["native_table_words"] == totals["table_entries"]
    assert totals["load_fixups"] == totals["original_base_fixups"] == totals["translations"]
    assert all(totals[name] for name in ("guard_hits", "fallback_cases", "repeated_destination_hits", "widened_source_loads"))
    return dict(totals=dict(totals), placements=placements, result_sha256=execution.digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    record = dict(sha256=digest, components=["bound-pic-execution.json", "pic-image-base-execution.json", "pic-target-execution.json"],
                  fixtures=["image-base-relative decoded switches with signed and zero-extending source loads",
                            "bound table labels, supplied profiles and index liveness",
                            "two translated locations at each original image base"], comparison=compare(image))
    args.out.write_text(json.dumps(record, indent=2) + "\n")


if __name__ == "__main__":
    main()
