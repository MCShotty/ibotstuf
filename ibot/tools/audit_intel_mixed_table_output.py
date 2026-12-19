"""Emit mixed PIC and absolute tables in a single native writer queue."""

import argparse
from collections import Counter
import hashlib
from itertools import permutations, product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_block_alignment import DEFAULT_THRESHOLD, NOP_BYTES, NOP_TABLE, OPTIONS_GLOBAL, PAD, PADDED
from .audit_intel_function_data import CONTROLLER, DATA_BLOCKS
from .audit_intel_function_data_emission import APPEND, APPENDED, FIRST_SYMBOL_MAP, POINTER_FIXUP, RELOCATION_FLAG, WRITER
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pic_index_execution import TABLE_RVA
from .audit_intel_pic_table_emission import LAYOUT_BASE, ORIGINAL_BASE, PIC_FIXUP
from .audit_intel_pic_table_lowering import SUCCESSOR, NativePicTableLowerer, TableRecord
from .audit_intel_runtime_relocations import RuntimeRelocationProbe
from .audit_intel_x86_shortening import map_ranges


FORMATS = {
    "table_relative": ((0x40, 0x10, 0x40), 0, True),
    "image_relative": ((0x380, 0x70, 0x48), TABLE_RVA, True),
    "absolute": ((0x10, 0x90), 0, False),
}
PLACEMENT = 0x1B000


class MixedTableWriter(NativePicTableLowerer):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, ((PAD, PADDED),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((NOP_TABLE, NOP_TABLE + 9 * 15 + 10),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(OPTIONS_GLOBAL & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)

    def write(self, records, prefix, capacity, flag):
        lowered, leading = self.lower_tables(records, prefix, len(records) if capacity else 0, 0)
        return self.emit_lowered(tuple(sorted(records)), lowered, leading, prefix, capacity, flag)

    def emit_lowered(self, records, lowered, leading, prefix, capacity, flag, *, block_vector=DATA_BLOCKS):
        effective_flag = self.get(RELOCATION_FLAG, "B")[0] if flag is None else flag
        original_map, = self.get(CONTROLLER + 0x338, "Q")
        symbols = self.read_tree(original_map)
        for record, (_, instructions) in zip(records, lowered, strict=True):
            if record.pic:
                continue
            for instruction in instructions:
                operand, = self.get(instruction + 0x10, "Q")
                expression, = self.get(operand + 8, "Q")
                symbol, = self.get(expression + 0x10, "Q")
                symbols[symbol] = 0
        second = self.reserve((1 + len(symbols)) * NODE_SIZE)
        self.put(CONTROLLER + 0x328, "4Q", FIRST_SYMBOL_MAP, 0, second, len(symbols))
        put_address_tree(self, FIRST_SYMBOL_MAP, ())
        put_address_tree(self, second, symbols.items())
        descriptors, pending = self.prepare_tables(LAYOUT_BASE, block_vector=block_vector)
        assert self.pointers(CONTROLLER + 0x300) == tuple(inst for _, group in lowered for inst in group)

        storage = self.reserve(capacity) if capacity else 0
        self.put(WRITER + 0x20, "3Q", storage, storage, storage + capacity)
        options, threshold = self.reserve(0x228), self.reserve(0x38)
        self.put(OPTIONS_GLOBAL, "Q", options)
        self.put(options + 0x220, "Q", threshold)
        self.put(threshold + 0x30, "i", DEFAULT_THRESHOLD)
        if leading is not None:
            self.put(FRAME + 0x230, "Q", leading)
            self.run_span(APPEND, APPENDED, ((x86.UC_X86_REG_R13, 0), (x86.UC_X86_REG_R15, 0)))
            assert self.machine.reg_read(x86.UC_X86_REG_R13) == prefix

        code, fields, expected_rows, data_offsets = bytearray(b"\x90" * prefix), [], [], []
        for record, (block, instructions) in zip(records, lowered, strict=True):
            width, fixup_kind = (4, PIC_FIXUP) if record.pic else (8, POINTER_FIXUP)
            gap = (-len(code)) % 8
            descriptor = descriptors[block]
            start, size = len(code) + gap, width * len(record.offsets)
            assert self.get(descriptor + 8, "I4xQQ") == (gap, size, start)
            label, = self.get(block + 0x70, "Q")
            assert self.get(label + 0x18, "Q") == (LAYOUT_BASE + start,)
            if gap:
                self.run_span(PAD, PADDED, ((x86.UC_X86_REG_R13, len(code)), (x86.UC_X86_REG_RCX, descriptor)))
                assert self.machine.reg_read(x86.UC_X86_REG_R13) == start
            code.extend(NOP_BYTES[gap])
            data_offsets.append((record.address, start, width, gap))
            self.put(FRAME + 0x230, "Q", block)
            self.run_span(APPEND, APPENDED, ((x86.UC_X86_REG_R13, start), (x86.UC_X86_REG_R15, 0)))
            code.extend(bytes(size))
            assert self.machine.reg_read(x86.UC_X86_REG_R13) == len(code)
            for slot, (instruction, case) in enumerate(zip(instructions, record.offsets, strict=True)):
                fixup, count, _, site, item_width = self.get(pending[instruction], "QII2Q")
                offset = start + width * slot
                assert (count, item_width, self.get(fixup, "2QI")) == (1, width, (instruction, LAYOUT_BASE + offset, fixup_kind))
                if record.pic:
                    anchor = ORIGINAL_BASE if record.bias else LAYOUT_BASE + start
                    fields.append((site, "i", LAYOUT_BASE + case - anchor))
                    expected_rows.append((5 if record.bias else 6, 1, 1, case, offset, offset, 0 if record.bias else start))
                else:
                    fields.append((site, "Q", LAYOUT_BASE + case))
                    if not effective_flag:
                        expected_rows.append((0, 1, 1, case, offset, offset, 0))
        assert not self.diagnostics
        self.resolve_table_items(flag)
        assert self.diagnostics == [0x15823B] * sum(row[0] == 0 for row in expected_rows)
        for site, form, expected in fields:
            assert self.get(site, form) == (expected,)
        begin, end, _ = self.get(WRITER + 0x20, "3Q")
        emitted = bytes(self.machine.mem_read(begin, end - begin))
        assert emitted == code and not self.data_rows(WRITER + 0xD8)
        relocations = tuple(self.data_rows(WRITER + 0xF0))
        assert relocations == tuple(expected_rows)
        return emitted, relocations, tuple(data_offsets)


def compare(image):
    writer, runtime = MixedTableWriter(image), RuntimeRelocationProbe(image)
    totals, witnesses, digest = Counter(), {}, hashlib.sha256()
    for order, prefix, capacity, flag in product(permutations(FORMATS), (0, 16), (0, 0x100), (0, 1)):
        records = tuple(TableRecord(TABLE_RVA + 0x80 * i, cases, cases, bias, pic)
                        for i, form in enumerate(order) for cases, bias, pic in (FORMATS[form],))
        data, rows, positions = writer.write(records[::-1], prefix, capacity, flag)
        first_invalid = next((i for i, row in enumerate(rows) if row[0] == 0), len(rows))
        assert (first_invalid < len(rows)) == (not flag)
        for base in BASES:
            expected = bytearray(data)
            translated = base + PLACEMENT
            assert apply_runtime_relocations(expected, rows, (), base, translated) == bool(flag)
            accepted, result = runtime.apply(rows, (), base, translated, body=data)
            assert accepted == bool(flag) and result == expected
            for ordinal, (kind, _, _, target, _, field, anchor) in enumerate(rows):
                if ordinal < first_invalid:
                    value = target + PLACEMENT if kind == 5 else target - anchor
                    assert struct.unpack_from("<i", result, field) == (value,)
                else:
                    assert result[field:field + (8 if kind == 0 else 4)] == bytes(8 if kind == 0 else 4)
            totals.update(runtime_replays=1, relocation_failures=not accepted, partial_outputs=not accepted and first_invalid > 0,
                          pic_writes=first_invalid, pic_writes_before_failure=first_invalid if not accepted else 0)
            digest.update(result)
        totals.update(layouts=1, table_blocks=len(records), relocation_rows=len(rows), copied_bytes=len(data),
                      alignment_bytes=sum(row[-1] for row in positions))
        snapshot = dict(order=order, flag=flag, positions=positions, rows=rows, first_unsupported=first_invalid if not flag else None)
        witnesses.setdefault(f"{'_'.join(order)}_{flag}", snapshot)
    assert totals["alignment_bytes"] and totals["partial_outputs"]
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
    instructions, ranges = observe_instruction_ranges(args.dll, image, {"advance_registry_iterator": SUCCESSOR})
    assert instructions[SUCCESSOR[0]].op_str == "rax, rdx"
    result = dict(sha256=digest, ranges=ranges, components=["pic-table-lowering.json", "absolute-table-output.json", "block-alignment.json"],
                  fixtures=["three registered tables and supplied placed case offsets",
                            "native block placement, padding, append and fixup queue",
                            "all six table orders, two load bases and both relocation flag values"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
