"""Recover FH3 split layout metadata and the combined IP-to-state array."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ

from .audit_intel_fh3_image_metadata import UNWIND, FH3ImageProbe
from .audit_intel_fh4_split_metadata import RELEASE_OLD_GROUPS
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


RANGES = {
    "select_split_fh3_layout": (0x128C4C, 0x128CA6),
    "write_combined_ip_row_count": (0x129517, 0x129571),
    "copy_fh3_ip_parts_into_output": (0x129901, 0x1299B7),
    "release_old_ip_group_storage": RELEASE_OLD_GROUPS,
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x128C56, "eax, dword ptr [rcx + 0x44]"), (0x129524, "0x12a4d0"), (0x12953D, "0x12a4d0"),
        (0x12956C, "eax, ecx"), (0x12956E, "dword ptr [rbp - 0xc], eax"), (0x12999C, "0x11ea80"),
    ):
        assert code[site].op_str == operands, (hex(site), code[site].op_str)
    return ranges


class FH3SplitProbe(FH3ImageProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (RELEASE_OLD_GROUPS,), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)


def compare(image):
    probe, totals, witnesses, digest = FH3SplitProbe(image), Counter(), [], hashlib.sha256()
    storages = ((0x180010000, 0x201, 0x1940), (0x7FFA12345670, 0x410, 0x4800))
    for gs, mode, slots, actions, typed, reordered, storage, cold_part in product(
        (False, True), (False, True), (0, 3), ((), UNWIND), (False, True), (False, True), storages, ((0x80, 2), (0xB00, 4)),
    ):
        frame = 0x35 if slots else 0
        hot, cold, references, ip, released = probe.emit_fh3(
            gs=gs, mode=mode, slots=slots, actions=actions, typed=typed, reordered=reordered,
            storage=storage, cold_part=cold_part, frame_register=frame,
        )
        totals.update(replays=1, bytes=(len(hot) + len(cold)) // 2, reference_rvas=len(references), ip_rows=len(ip),
                      released_vectors=released, chained_unwind_records=1)
        result = dict(gs=gs, writer_mode=mode, unwind_slots=slots, actions=actions, typed=typed, reordered=reordered,
                      storage=storage, cold_part=cold_part, frame_register=frame, hot=hot, cold=cold,
                      reference_rvas=references, ip_rows=ip, released_vectors=released)
        digest.update(repr(result).encode("ascii"))
        if slots and actions and typed and storage == storages[0] and (gs or mode):
            witnesses.append(result)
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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["fh3-image-metadata.json", "fh4-split-metadata.json"],
                  fixtures=["native lifted FH3 data and supplied hot and cold block placements",
                            "cold code before and after hot code in RVA space"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
