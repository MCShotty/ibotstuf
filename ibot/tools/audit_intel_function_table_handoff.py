"""Carry the native owner-gated table blocks through both output drivers."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile

from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_function_data import CONTROLLER
from .audit_intel_function_data_emission import INIT_RELOCATION_STATE, PREPARE, RELOCATION_FLAG, RESOLVED
from .audit_intel_function_table_walk import FUNCTION_OFFSETS, TABLE_GROUPS, FunctionTableWalk
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_mixed_table_output import PLACEMENT
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pic_table_emission import QUEUE_TEST
from .audit_intel_static_image_emission import StaticEmissionProbe, pe_fixture


RANGES = {"prepare_ordered_block_for_fixups": (PREPARE, 0x1543F1), "skip_empty_fixup_vector": QUEUE_TEST}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x154348, "rdi, 8"), (0x15434C, "rdi, qword ptr [rbp + 0x290]"),
        (0x154359, "rsi, qword ptr [rdi]"), (0x15436A, "rcx, 0x52700000526"), (0x1543EC, "0x2c5c40"),
        (0x1579F4, "qword ptr [rcx + 0x308], rax"), (0x1579FB, hex(RESOLVED)),
    ):
        assert instructions[site].op_str == operands, hex(site)
    return ranges


def compare(image):
    writer, normal, static = FunctionTableWalk(image), NormalTableHandoff(image), StaticEmissionProbe(image)
    totals, witnesses, digest = Counter(), {}, hashlib.sha256()
    for groups, ignored_bits, prefix, capacity in product(TABLE_GROUPS, range(8), (8, 16), (0, 0x100)):
        ignored = tuple(owner for i, owner in enumerate(FUNCTION_OFFSETS) if ignored_bits & (1 << i))
        active, output, lowered, leading = writer.walk(groups, ignored, 8 if capacity else 0, (), prefix=prefix)
        records = tuple(row for row, _, _ in lowered)
        blocks = tuple((block, items) for _, block, items in lowered)
        writer.invoke(INIT_RELOCATION_STATE)
        assert writer.get(RELOCATION_FLAG, "2B") == (0, 0)
        body, rows, positions = writer.emit_lowered(records, blocks, leading, prefix, capacity, None,
                                                   block_vector=CONTROLLER + 0x228)
        accepted = all(row.pic for row in records)
        assert accepted == all(row[0] != 0 for row in rows)
        assert body[:prefix] == b"\x90" * prefix
        assert tuple(address for address, *_ in positions) == tuple(record.address for record in records)

        for original in BASES:
            translated = original + PLACEMENT
            expected = bytearray(body)
            assert apply_runtime_relocations(expected, rows, (), original, translated) == accepted
            ok, payload = normal.apply(rows, (), original, translated, body=body)
            assert ok == accepted and payload == expected
            totals.update(normal_outputs=1, normal_rejections=not ok, partial_writes=not ok and payload != body)
            digest.update(payload)

        section_count, section_alignment = (1, 0x1000) if prefix == 8 else (7, 0x2000)
        pe, rva, raw = pe_fixture(section_count, section_alignment, 0x200, b"owner-table-overlay")
        static_output = static.write_image(pe, body, rva, raw, 0x200, section_alignment, False, fixups=(rows, ()))
        assert static_output["status"] == ("appended" if accepted else "fixups_rejected")
        totals.update(layouts=1, emitted_tables=len(records), static_outputs=1, static_rejections=not accepted,
                      absolute_tables=sum(not row.pic for row in records), empty_table_queues=not records,
                      absolute_rows=sum(row[0] == 0 for row in rows), pic_rows=sum(row[0] != 0 for row in rows))
        snapshot = dict(active=active, ignored=ignored, ordered_tables=output, positions=positions, rows=rows,
                        normal_output=accepted, static_output=static_output["status"])
        digest.update(repr(snapshot).encode("ascii"))
        digest.update(bytes.fromhex(static_output["file_sha256"]))
        witnesses.setdefault(f"{len(records)}_{len(ignored)}_{accepted}_{prefix}", snapshot)

    assert totals["normal_rejections"] == 2 * totals["static_rejections"]
    assert totals["empty_table_queues"] and totals["partial_writes"] and totals["absolute_rows"]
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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["function-table-walk.json", "mixed-table-handoff.json"],
                  fixtures=["supplied writer function tree, registered tables, and laid-out case symbols",
                            "native block queue, initialized relocation state, and prepared private PE buffers"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
