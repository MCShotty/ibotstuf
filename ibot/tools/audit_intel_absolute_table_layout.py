"""Compare portable absolute and mixed jump-table output against the pinned Intel writer."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile

from ibot.reference.jump_tables import (
    AbsoluteJumpTable, RelativeCodeFixup, RelativeJumpTable, absolute_dispatch_relocation, stage_jump_tables,
)
from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_absolute_dispatch_writer import audit as native_dispatch
from .audit_intel_compiled_absolute_switch import build
from .audit_intel_mixed_table_handoff import NormalTableHandoff
from .audit_intel_mixed_table_output import MixedTableWriter
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_pic_index_execution import TABLE_RVA
from .audit_intel_pic_table_lowering import TableRecord


def compare_dispatch(dll):
    native = native_dispatch(dll)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    totals, examples, digest = Counter(), [], hashlib.sha256()
    with TemporaryDirectory() as temp:
        sources = {}
        for base in (0x400000, 0x60000000):
            _, _, facts = build(Path(temp), base)
            sources[facts["sha256"]] = base + facts["table_rva"]
        for case in native["cases"]:
            original, translated = case["image_base"], case["compiler_layout_base"]
            body = bytes.fromhex(case["code_and_placeholders"])
            # Decode the complete placed function, stopping at its alignment NOP.
            table_at = case["descriptor_table_address"] - translated
            instructions = list(decoder.disasm(body[:table_at], translated))
            assert instructions[-1].mnemonic == "nop" and instructions[-1].address + instructions[-1].size == translated + table_at
            code = body[:instructions[-1].address - translated]
            jump, = (i for i in instructions if i.mnemonic == "jmp")
            assert jump.address - translated == case["dispatch_at"] and jump.disp_size == 4
            guard, = (i for i in instructions if i.mnemonic in ("ja", "jbe"))
            assert guard.address - translated == case["guard"]["offset"] and guard.imm_size == 1
            guard_rva = guard.address - translated
            guard_fixup = RelativeCodeFixup(guard_rva, guard.imm_offset, guard.imm_size, case["guard"]["target"])
            dispatch_row = absolute_dispatch_relocation(original, translated, jump.address - translated, jump.disp_offset)
            targets = tuple(address - translated for address in case["descriptor_case_addresses"])
            table = AbsoluteJumpTable(sources[case["source_sha256"]], targets)
            staged = stage_jump_tables(code, (table,), instruction_relocations=(guard_fixup, dispatch_row))
            assert staged.data == body and staged.table_offsets == ((table.source_address, table_at),)
            assert staged.relocations == tuple(tuple(row) for row in case["relocations"])
            totals.update(layouts=1, records=len(staged.relocations), case_slots=len(targets), copied_bytes=len(body))
            digest.update(staged.data + repr(staged.relocations).encode("ascii"))
            if len(examples) < 3:
                examples.append(dict(source_base=original, translated_base=translated, dispatch=dispatch_row, case_offsets=targets,
                                     staged_table_at=table_at, normal_driver=case["normal"], static_driver=case["static"]))
    return dict(totals=totals, examples=examples, native_comparison_sha256=digest.hexdigest())


def compare_mixed(image):
    writer, consumer = MixedTableWriter(image), NormalTableHandoff(image)
    shapes = (((0, 16, 0), (), (31, 4, 31, 0)), ((7,), (7, 9), (9, 7, 9)))
    totals, digest = Counter(), hashlib.sha256()
    for shape, formats, prefix in product(shapes, product(("absolute", "table", "image"), repeat=3), (0, 8, 24)):
        if "absolute" not in formats:
            continue
        records, tables = [], []
        for i, (kind, targets) in enumerate(zip(formats, shape, strict=True)):
            address = TABLE_RVA + 0x80 * i
            records.append(TableRecord(address, targets, targets, TABLE_RVA if kind == "image" else 0, kind != "absolute"))
            table = AbsoluteJumpTable(address, targets) if kind == "absolute" else RelativeJumpTable(address, targets, kind == "image")
            tables.append(table)
        body, rows, positions = writer.write(tuple(reversed(records)), prefix, 0x100, None)
        staged = stage_jump_tables(b"\x90" * prefix, reversed(tables))
        assert (staged.data, staged.relocations) == (body, rows)
        assert staged.table_offsets == tuple((address, start) for address, start, _, _ in positions)
        has_slots = any(isinstance(t, AbsoluteJumpTable) and t.target_offsets for t in tables)
        totals.update(layouts=1, blocks=len(tables), slots=len(rows),
                      absolute_slots=sum(len(t.target_offsets) for t in tables if isinstance(t, AbsoluteJumpTable)),
                      empty_tables=sum(not t.target_offsets for t in tables), accepted_layouts=int(not has_slots))
        for delta in (-0x3000, 0, 0x5000):
            original = 0x140000000
            ok, actual = consumer.apply(rows, (), original, original + delta, body=body, exception=0)
            predicted = bytearray(staged.data)
            assert apply_runtime_relocations(predicted, staged.relocations, (), original, original + delta) == ok == (not has_slots)
            assert actual == predicted
            totals.update(driver_runs=1, rejected=int(not ok), runs_with_earlier_writes=int(not ok and actual != body))
            digest.update(actual + repr(staged.relocations).encode("ascii"))
    assert totals["accepted_layouts"] and totals["runs_with_earlier_writes"]
    return dict(totals=totals, native_comparison_sha256=digest.hexdigest())


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    return dict(sha256=REFERENCE_SHA256, compiled_switch=compare_dispatch(dll), mixed_tables=compare_mixed(image),
                fixtures=["original repaired code with unresolved x86 fields, case placements and symbolic guard targets",
                          "independent decoding of x86 displacement and immediate positions",
                          "mixed empty, repeated and nonempty table records supplied in reverse address order"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
