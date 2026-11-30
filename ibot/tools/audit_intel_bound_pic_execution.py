"""Execute Intel PIC switch guards with tables lowered from their native bound labels."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile

from .audit_intel_decoded_jump_fetches import NativeFetchReplay
from .audit_intel_decoded_jump_labels import DecodedJumpLabels
from .audit_intel_decoded_jump_selection import DecodedJumpSelection
from .audit_intel_decoded_jump_tables import REGISTER_SETS, TARGET_PATTERNS, DecodedJumpTables
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pic_image_base_execution import ImageBasePicExecution
from .audit_intel_pic_index_execution import TABLE_RVA, PicIndexExecution
from .audit_intel_pic_table_emission import LAYOUT_BASE, ORIGINAL_BASE
from .audit_intel_pic_table_lowering import NativePicTableLowerer
from .audit_intel_pic_target_execution import PicTargetExecution


class BoundPicTable:
    table_alignment = 8
    table_writer_class = NativePicTableLowerer

    def bind_table(self, labels, edges, bias):
        self.source_labels = labels
        self.source_cases = tuple(case for _, case in edges)
        self.source_bias = bias

    def emit_table(self, table_offset, cases, placed_cases, code, *, image_base_anchor=False):
        assert cases == self.source_cases and image_base_anchor == bool(self.source_bias)
        assert table_offset % self.table_alignment == 0
        prefix = code[:table_offset]
        offsets = tuple(placed_cases[case] for case in cases)
        writer = self.table_writer
        block, instructions, leading = writer.lower_table(self.source_labels, offsets, self.source_bias, table_offset, 0x100,
                                                           0, leading_bytes=prefix)
        emitted, values, rows = writer.emit_pic_block(block, instructions, table_offset, 0x100,
                                                      leading_block=leading, leading_bytes=prefix)
        assert emitted == code
        label, = writer.get(block + 0x70, "Q")
        assert writer.get(label + 0x18, "Q") == (LAYOUT_BASE + table_offset,)
        anchor = ORIGINAL_BASE if image_base_anchor else LAYOUT_BASE + table_offset
        assert values == tuple(LAYOUT_BASE + offset - anchor for offset in offsets)
        assert tuple(row[0] for row in rows) == ((5 if image_base_anchor else 6),) * len(cases)
        self.totals.update(native_table_blocks=1, native_emitted_bytes=len(emitted), native_table_words=len(values),
                           repeated_table_slots=len(cases) - len(set(self.source_labels)))
        return emitted, values, rows


class BoundIndexExecution(BoundPicTable, PicIndexExecution):
    pass


class BoundTargetExecution(BoundPicTable, PicTargetExecution):
    pass


class BoundImageBaseExecution(BoundPicTable, ImageBasePicExecution):
    pass


class BoundSwitchReplay:
    def __init__(self, image):
        self.index = BoundIndexExecution(image)
        self.target = BoundTargetExecution(image)
        self.image_base = BoundImageBaseExecution(image)
        self.index_fetch = NativeFetchReplay(image, on_fallback=self.index.replay)
        self.image_base_fetch = NativeFetchReplay(image, on_fallback=self.image_base.replay)
        self.selection = DecodedJumpSelection(image, on_selection=self.selected)
        self.labels = DecodedJumpLabels(image, on_binding=self.bind)
        self.discover = DecodedJumpTables(image, on_discovery=self.labels.replay)
        self.accepted = Counter()

    def selected(self, transfer, index, count, targets, ranked, selected, by_target, instructions, source):
        if by_target:
            if self.bias:
                return
            mode, replay = "target", self.target.replay
        elif self.bias:
            mode, replay = "image_base", self.image_base_fetch.replay
        else:
            mode, replay = "index", self.index_fetch.replay
        self.accepted[mode] += 1
        replay(transfer, index, count, targets, ranked, selected, by_target, instructions, source)

    def bind(self, transfer, labels, edges, index, fetches, source):
        assert (fetches[1][3][4][0] == SYMBOL) == bool(self.bias)
        contexts = (self.image_base,) if self.bias else (self.index, self.target)
        for execution in contexts:
            execution.bind_table(labels, edges, self.bias)
        self.selection.replay(transfer, labels, edges, index, fetches, source)


def compare(image):
    replay = BoundSwitchReplay(image)
    replay.target.register_probe.check_option_gates()
    for registers, swapped, self_defined, prefix, targets, (bias, wide) in product(
        REGISTER_SETS[:2], (False, True), (False, True), (0, 9), TARGET_PATTERNS,
        ((0, True), (TABLE_RVA, True), (TABLE_RVA, False)),
    ):
        replay.bias = bias
        replay.discover.replay(registers, swapped, wide, self_defined, bias, prefix, targets)
    result = {}
    for mode in ("index", "target", "image_base"):
        execution = getattr(replay, mode)
        counts = execution.totals
        assert counts["translations"] == (1 if mode == "index" else 2) * replay.accepted[mode]
        assert counts["native_table_blocks"] == counts["translations"]
        assert counts["native_table_words"] == counts["table_entries"]
        assert counts["execution_pairs"] > counts["fallback_cases"] > 0
        result[mode] = dict(totals=dict(counts), result_sha256=execution.digest.hexdigest())
    assert replay.target.totals["repeated_destination_hits"] > 0
    return dict(discovered_switches=replay.discover.totals["decoded_switches"], bound_tables=replay.labels.totals["tables"], modes=result)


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
    result = dict(sha256=digest, components=["pic-table-lowering.json", "pic-index-execution.json", "pic-target-execution.json",
                                             "pic-image-base-execution.json"],
                  fixtures=["decoded native switch and label vector, supplied profiles and destination block placements",
                            "guard bytes placed before the table as a native leading data block",
                            "native bound table lowering, native fixup writers and paired private execution"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
