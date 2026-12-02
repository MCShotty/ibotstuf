"""Compare the portable relative-table writer with the original Intel table and relocation workers."""

import argparse
from collections import Counter
import hashlib
from itertools import permutations, product
import json
from pathlib import Path
import struct

import pefile

from ibot.reference.jump_tables import RelativeJumpTable, stage_relative_jump_tables
from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_block_alignment import DEFAULT_THRESHOLD, BlockAlignmentProbe
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_mixed_table_output import MixedTableWriter
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pic_index_execution import TABLE_RVA
from .audit_intel_pic_table_lowering import TableRecord


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    writer, relocator, alignment = MixedTableWriter(image), NormalTableHandoff(image), BlockAlignmentProbe(image)
    padding = []
    for length in range(16):
        source = bytes(range(length))
        position, gap, _ = alignment.place(length, 0, 8, 8, optional=False, shortened=False)
        native = alignment.pad(length, threshold=DEFAULT_THRESHOLD, reserved=8)
        portable = stage_relative_jump_tables(source, [RelativeJumpTable(TABLE_RVA, (1, 0))])
        assert len(native) == gap and portable.table_offsets == ((TABLE_RVA, position),)
        assert portable.data == source + native + bytes(8)
        padding.append(dict(code_bytes=length, table_at=position, padding=native.hex()))

    digest, totals, examples = hashlib.sha256(), Counter(), []
    shapes = (((0, 16, 0), (), (31, 4, 31, 0)), ((7,), (7, 9), (9, 7, 9)))
    for shape, kinds, order, prefix in product(shapes, product((False, True), repeat=3), permutations(range(3)), (0, 8, 24)):
        # Sort keys belong to the source registry. Each permutation changes which table gets which key.
        records = tuple(TableRecord(TABLE_RVA + 0x80 * i, shape[j], shape[j], TABLE_RVA if kinds[j] else 0, True)
                        for i, j in enumerate(order))
        tables = tuple(RelativeJumpTable(r.address, r.offsets, bool(r.bias)) for r in reversed(records))
        source = b"\x90" * prefix
        staged = stage_relative_jump_tables(source, tables)
        native, rows, positions = writer.write(tuple(reversed(records)), prefix, 0x100, None)
        assert (staged.data, staged.relocations) == (native, rows)
        assert staged.table_offsets == tuple((address, start) for address, start, _, _ in positions)
        counts = dict(layouts=1, table_blocks=len(tables), empty_tables=sum(not r.offsets for r in records),
                      slots=len(rows), repeated_slots=sum(len(r.offsets) - len(set(r.offsets)) for r in records))
        totals.update(counts)
        for delta in (-0x3000, 0, 0x5000):
            base = 0x140000000
            ok, actual = relocator.apply(rows, (), base, base + delta, body=native, exception=0)
            portable_output = bytearray(staged.data)
            assert ok and apply_runtime_relocations(portable_output, staged.relocations, (), base, base + delta)
            assert actual == portable_output
            for r, (_, start) in zip(records, staged.table_offsets, strict=True):
                assert struct.unpack_from(f"<{len(r.offsets)}i", actual, start) == tuple(
                    offset + delta if r.bias else offset - start for offset in r.offsets)
            totals["relocation_runs"] += 1
            digest.update(actual)
        digest.update(repr((tuple(order), kinds, prefix, rows, positions)).encode())
        if order == (1, 0, 2) and kinds == (False, True, False) and prefix == 8:
            inputs = [dict(address=r.address, placed_targets=r.offsets, anchor="image" if r.bias else "table") for r in records]
            examples.append(dict(tables=inputs, positions=positions, data=staged.data.hex(), rows=rows))
    return dict(sha256=REFERENCE_SHA256, totals=totals, matrix_sha256=digest.hexdigest(), padding=padding, examples=examples)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
