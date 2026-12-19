"""Verify native FH4 output after a function is split into hot and cold parts."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ

from .audit_intel_fh4_image_metadata import BLOCK_OFFSETS, FH4ImageProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


RELEASE_OLD_GROUPS = (0x127700, 0x1277E3)
RANGES = {
    "set_split_flag_and_account_for_cold_runtime_record": (0x1247EB, 0x124845),
    "write_split_ip_table_rows": (0x125DE5, 0x125E79),
    "fill_hot_and_cold_ip_records": (0x1262A5, 0x12635B),
    "emit_cold_runtime_record": (0x11EDFE, 0x11EE9A),
    "release_old_ip_group_storage": RELEASE_OLD_GROUPS,
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x124822, "byte ptr [rcx + 0x28], 2"), (0x124826, "rax, 0x1c"),
        (0x125DE5, "byte ptr [rbp - 0x10], 4"), (0x1262FC, "edx, edx"),
        (0x1262FE, "0x1277f0"), (0x126351, "edx, 1"), (0x126356, "0x1277f0"),
        (0x11EE7B, "0x11ea80"), (0x11EE8F, "eax, 0x21"), (0x1277B8, "0x3ba304"),
    ):
        assert code[site].op_str == operands, (hex(site), code[site].op_str)
    return ranges


class FH4SplitProbe(FH4ImageProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (RELEASE_OLD_GROUPS,), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)


def compare(image):
    probe, totals, witnesses, digest = FH4SplitProbe(image), Counter(), [], hashlib.sha256()
    layouts = (((0, 32, 7, 12, 40), (0xD00, 2)), (BLOCK_OFFSETS, (0x18C0, 4)))
    storages = ((0x180010000, 0x201, 0x1940, 0x6B0), (0x7FFA12345670, 0x410, 0x4800, 0x12B0))
    for gs, mode, slots, actions, states, layout, storage in product(
        (False, True), (False, True), (0, 3), (False, True), (False, True), layouts, storages,
    ):
        order, cold_part = layout
        frame = 0x35 if slots else 0
        hot, cold, relocations, groups, released = probe.emit_metadata(
            gs=gs, mode=mode, slots=slots, active_unwind=actions, active_ip=states,
            order=order, storage=storage, cold_part=cold_part, frame_register=frame,
        )
        totals.update(replays=1, bytes=(len(hot) + len(cold)) // 2, reference_rvas=len(relocations),
                      hot_ip_rows=len(groups[0]), cold_ip_rows=len(groups[1]), empty_ip_maps=sum(not rows for rows in groups),
                      chained_unwind_records=1, released_vectors=released)
        witness = dict(gs=gs, writer_mode=mode, unwind_slots=slots, frame_register=frame, action_map=actions,
                       ip_map=states, block_order=order, cold_part=cold_part, storage=storage, hot=hot, cold=cold,
                       reference_rvas=relocations, ip_groups=groups, released_vectors=released)
        digest.update(repr(witness).encode("ascii"))
        if slots and actions and storage == storages[0] and (states or gs and mode):
            witnesses.append(witness)
    return dict(totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["fh4-image-metadata.json"],
                  fixtures=["originally unsplit lifted and bound metadata with supplied separate hot and cold layouts",
                            "output buffers placed consecutively in RVA space and separate in the replay"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
