"""Trace Intel's eight-byte jump-table entries into the writer and relocation loop."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile

from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_function_data import CONTROLLER
from .audit_intel_function_data_emission import FIRST_SYMBOL_MAP, POINTER_FIXUP, RELOCATION_FLAG, SECOND_SYMBOL_MAP, WRITER
from .audit_intel_icp_jump_validation import FUNCTION, JumpTableValidationProbe
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pic_index_execution import TABLE_RVA
from .audit_intel_pic_table_lowering import NativePicTableLowerer, TableRecord
from .audit_intel_static_exception_words import StaticExceptionProbe


RANGES = {
    "stage_absolute_table_item": (0x154600, 0x1546BF),
    "append_absolute_table_item": (0x1570F0, 0x157113),
    "dispatch_absolute_table_fixup": (0x157E40, 0x157E62),
    "write_absolute_target_in_item_buffer": (0x1581D6, 0x15823B),
    "read_fixup_target_from_second_map_path": (0x158892, 0x1588C5),
}
PATTERNS = ((0x40, 0x50, 0x60), (0x60, 0x40, 0x60), (0x41, 0x60, 0x7F))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x154607, "eax, dword ptr [rax + 0x2f4]"), (0x1570F0, "ecx, dword ptr [r14 + 0x2ec]"),
        (0x157E46, "0x158040"), (0x1581F1, "qword ptr [rcx + rdx], rax"), (0x158222, "0x157a6f"),
        (0x1588BE, "edx, edx"), (0x1588C0, "0x157a28"),
    ):
        assert instructions[site].op_str == operands, hex(site)
    assert rip_target(instructions[0x15821B], 0) == RELOCATION_FLAG
    return ranges


def resolve_absolute_table(writer, labels, offsets, prefix, capacity, flag, mapped, layout_base, *,
                           table_address=TABLE_RVA, leading_bytes=None):
    record = TableRecord(table_address, labels, offsets, 0, False)
    lowered, leading = writer.lower_tables((record,), prefix, int(bool(capacity)), 0, layout_base=layout_base,
                                            leading_bytes=leading_bytes)
    (block, instructions), = lowered
    symbols = []
    for instruction in instructions:
        pointer, = writer.get(instruction + 0x10, "Q")
        expression, = writer.get(pointer + 8, "Q")
        symbol, = writer.get(expression + 0x10, "Q")
        symbols.append(symbol)
    writer.put(CONTROLLER + 0x328, "4Q", FIRST_SYMBOL_MAP, 0, SECOND_SYMBOL_MAP, 0)
    put_address_tree(writer, FIRST_SYMBOL_MAP, ())
    put_address_tree(writer, SECOND_SYMBOL_MAP, ((symbol, 0) for symbol in dict.fromkeys(symbols) if mapped))
    data, fields = writer.resolve_table_block(block, instructions, prefix, capacity, 8, POINTER_FIXUP,
                                               leading_block=leading, leading_bytes=leading_bytes,
                                               layout_base=layout_base, relocation_flag=flag)
    values = tuple(writer.get(field, "Q")[0] for field in fields)
    assert not writer.data_rows(WRITER + 0xD8)
    return data, values, tuple(writer.data_rows(WRITER + 0xF0))


def compare(image):
    scan = JumpTableValidationProbe(image)
    writer, runtime = NativePicTableLowerer(image), StaticExceptionProbe(image)
    totals, witnesses, digest = Counter(), {}, hashlib.sha256()
    for destinations in PATTERNS:
        offsets = tuple(FUNCTION + offset for offset in destinations)
        admitted, targets, fragment = scan.scan(offsets, pic=False, disassembled=destinations)
        assert admitted and targets == offsets and not fragment
        for base, prefix, capacity, flag, mapped in product(BASES, (0, 0x100), (0, 0x100), (0, 1), (False, True)):
            layout_base = base + 0x11000
            data, targets_written, rows = resolve_absolute_table(writer, targets, destinations, prefix, capacity, flag,
                                                                 mapped, layout_base)
            assert targets_written == tuple(layout_base + offset for offset in destinations)
            expected = tuple((0, 1, 1, offset, prefix + 8 * i, prefix + 8 * i, 0) for i, offset in enumerate(destinations))
            assert rows == (() if flag else expected), (mapped, flag, rows, expected)
            diagnostics = () if flag else (0x15823B,) if mapped else (0x15823B, 0x158376)
            assert tuple(writer.diagnostics) == diagnostics * len(targets), (mapped, flag, writer.diagnostics)
            runtime.initial_bytes, runtime.offsets, runtime.regions = data, (), ()
            runtime.checks, runtime.outside = [], []
            for static, exception in product((False, True), (False, True)):
                translated = layout_base - base if static else layout_base
                original = 0 if static else base
                ok, output = runtime.apply(rows, (), original, translated, static=static, exception=exception, body=data)
                reference = bytearray(data)
                assert ok == apply_runtime_relocations(reference, rows, (), original, translated, static=static) == bool(flag)
                assert output == reference == data
                totals.update(runtime_replays=1, runtime_rejections=not ok)
                digest.update(output)
            assert not runtime.checks and not runtime.outside
            totals.update(tables=1, descriptor_writes=len(targets_written), copied_pointer_bytes=len(data) - prefix, relocation_rows=len(rows),
                          diagnostic_events=len(writer.diagnostics), repeated_slots=len(targets) - len(set(targets)))
            snapshot = dict(prefix=prefix, relocation_flag=flag, mapped_targets=mapped, placed_module=layout_base,
                            copied_words=data[prefix:].hex(), descriptor_words=targets_written, diagnostics=writer.diagnostics, rows=rows)
            witnesses.setdefault(f"{flag}_{mapped}_{prefix}", snapshot)
            digest.update(repr(snapshot).encode("ascii"))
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
    record = dict(sha256=digest, ranges=observe(args.dll, image), components=["pic-table-lowering.json", "icp-jump-validation.json"],
                  fixtures=["native validated absolute entries with supplied case symbols and placements",
                            "absolute table lowering and native writer buffers through late fixup resolution",
                            "relocation flag and target map controls with returning diagnostic callbacks"], comparison=compare(image))
    args.out.write_text(json.dumps(record, indent=2) + "\n")


if __name__ == "__main__":
    main()
