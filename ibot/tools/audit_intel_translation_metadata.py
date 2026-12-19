"""Replay Intel's relocation vectors through the finalized metadata root."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.translation_metadata import RelocationMetadata, read_relocation_table, read_translation_relocations
from .audit_intel_function_data import LABELS, TARGETS, FunctionData
from .audit_intel_function_data_emission import FIXUP_VTABLE, WRITER
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_relocation_serialization import (
    CALLBACKS, RESULT, ROW, ROW_DESTROY, ROW_STORAGE, WRITE_TABLE, RelocationSerializationProbe,
)


BEGIN, FINISHED = 0xC5E9D, 0xC62E1
VECTOR, DESTROY_CALLBACK = 0xD3200, 0xD2730
RANGES = {
    "serialize_translation_metadata_root": (BEGIN, FINISHED),
    "enumerate_relocations_and_serialize_offset_vector": (VECTOR, 0xD34A4),
    "prepare_flatbuffer_vector": (0xD2430, 0xD25BD),
    "finish_flatbuffer_vector": (0xD25C0, 0xD2665),
    "bind_vector_to_root_field": (0xD1BC0, 0xD1C66),
    "release_embedded_callback": (DESTROY_CALLBACK, 0xD273F),
}
VECTOR_ORDER = (0xF0, 0xD8, 0xC0)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, vector_offset in zip((0xC5EB7, 0xC5F55, 0xC5FE9), VECTOR_ORDER, strict=True):
        table, entry = CALLBACKS[vector_offset]
        assert rip_target(instructions[site], 1) == table
        implementation, destroy = struct.unpack("<QQ", read_rva(image, table + 16, 8) + read_rva(image, table + 32, 8))
        preferred = image.OPTIONAL_HEADER.ImageBase
        assert (implementation - preferred, destroy - preferred) == (entry, DESTROY_CALLBACK)
    for site, mnemonic, operands in (
        (0xC5F1D, "call", "0xd3200"), (0xC5FB1, "call", "0xd3200"), (0xC6045, "call", "0xd3200"),
        (0xD330A, "call", "qword ptr [rax + 0x10]"), (0xD3360, "mov", "r13d, dword ptr [rsi + rbx*4 - 4]"),
        (0xD3438, "mov", "dword ptr [rax - 4], r15d"), (0xC6075, "mov", "r14, qword ptr [rax + 0x108]"),
        (0xC618B, "mov", "dx, 0xe"), (0xC6197, "mov", "dx, 0xc"), (0xC61A6, "mov", "dx, 0xa"),
        (0xC61B5, "mov", "dx, 8"), (0xC6232, "mov", "dx, 6"), (0xC62B2, "mov", "dx, 4"),
        (0xC62C4, "call", "0x59d80"), (0xC62DC, "call", "0xd0c60"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, root_slots={"layout": 12, "trampolines": 10, "remaining": 8, "words": 14},
                synthetic_inputs=["earlier root tables", "input rows for the third relocation vector",
                                  "word vector and initial FlatBufferBuilder storage",
                                  "runtime allocation, zeroing and memory copying"])


class TranslationMetadataProbe(RelocationSerializationProbe):
    code_ranges = {**RelocationSerializationProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        for table, entry in CALLBACKS.values():
            self.put(table + 16, "Q", entry)
            self.put(table + 32, "Q", DESTROY_CALLBACK)

    def zero(self, uc, address, size, data):
        target, value, count = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert value == 0 and count < 0x8000
        uc.mem_write(target, bytes(count))
        uc.reg_write(UC_X86_REG_RAX, target)

    def seed_relocations(self, offset, rows):
        start = self.reserve(40 * len(rows)) if rows else 0
        for index, row in enumerate(rows):
            self.put(start + 40 * index, "Q" + ROW_STORAGE, FIXUP_VTABLE, *row)
        end = start + 40 * len(rows)
        self.put(WRITER + offset, "3Q", start, end, end)

    def table(self, builder, row):
        if row is None:
            return 0
        self.put(ROW, "Q" + ROW_STORAGE, FIXUP_VTABLE, *row)
        self.invoke(WRITE_TABLE, ROW, RESULT, builder)
        serialized = self.get(RESULT, "Q")[0]
        backwards = self.get(serialized + 0x10, "I")[0]
        self.invoke(ROW_DESTROY, serialized, 1)
        return backwards

    def check_native_rows(self, address, data, expected):
        root = address + self.get(address, "I")[0]
        vtable = root - self.get(root, "i")[0]
        assert len(data) >= root - address and self.get(vtable, "H") == (16,)
        for slot, rows in zip((12, 10, 8), expected, strict=True):
            field = root + self.get(vtable + slot, "H")[0]
            assert field > root
            vector = field + self.get(field, "I")[0]
            assert self.get(vector, "I") == (len(rows),)
            for i, row in enumerate(rows):
                offset = vector + 4 + 4 * i
                assert self.decode(offset + self.get(offset, "I")[0]) == row

    def serialize(self, rows, words, prior_tables, capacity):
        builder = self.reserve(0x88)
        self.put(builder + 0x18, "Q", capacity)
        self.put(builder + 0x20, "I", 0x7FFFFFFF)
        self.put(builder + 0x28, "Q", 8)
        self.put(builder + 0x70, "QH", 1, 0x100)
        earlier = tuple(self.table(builder, row) for row in prior_tables)
        storage = self.reserve(4 * len(words)) if words else 0
        if words:
            self.put(storage, f"{len(words)}I", *words)
        end = storage + 4 * len(words)
        self.put(WRITER + 0x108, "3Q", storage, end, end)
        self.put(FRAME + 0x1288, "3Q", builder, WRITER, earlier[1])
        self.put(FRAME + 0x11E8, "Q", earlier[0])
        self.run_span(BEGIN, FINISHED, instruction_limit=700_000)
        address, data = self.view(builder)
        offsets = tuple(len(data) - position if position else None for position in earlier)
        actual = read_translation_relocations(data)
        expected = RelocationMetadata(offsets, *rows, words)
        assert actual == expected, (actual, expected)
        for table, row in zip(actual.earlier_tables, prior_tables, strict=True):
            if table is not None:
                assert read_relocation_table(data, table) == row and self.decode(address + table) == row
        self.check_native_rows(address, data, rows)
        return data


def fixture_rows(count, first):
    return tuple(((first + i) % 7, first & 1, (i >> 1) & 1, 0x12340 + 4 * i, 3 * i,
                  0xFEDC0000 + i, (1 << 64) - 1 - i) for i in range(count))


def compare(image):
    probe = TranslationMetadataProbe(image)
    digest = hashlib.sha256()
    totals = dict(buffers=0, native_layout_and_trampoline_rows=0, verified_relocations=0,
                  native_row_reads=0, word_rows=0, earlier_tables_preserved=0, empty_relocation_vectors=0)
    prior_record = fixture_rows(2, 6)

    def check(rows, words, earlier, capacity):
        data = probe.serialize(rows, words, earlier, capacity)
        digest.update(struct.pack("<I", len(data)))
        digest.update(data)
        relocations = sum(map(len, rows))
        previous = sum(row is not None for row in earlier)
        totals["buffers"] += 1
        totals["verified_relocations"] += relocations
        totals["native_row_reads"] += relocations + previous
        totals["word_rows"] += len(words)
        totals["earlier_tables_preserved"] += previous
        totals["empty_relocation_vectors"] += sum(not vector for vector in rows)

    records = (FunctionData(3, TARGETS, LABELS), FunctionData(1, TARGETS, LABELS + 0x40),
               FunctionData(1, TARGETS + 0x100, LABELS + 0x80), FunctionData(3, TARGETS, LABELS + 0xC0))
    for flag, first_map, prefix, capacity in product((0, 1), (False, True), (0, 7), (16, 0x400)):
        *_, layout, trampolines, _ = probe.emit(records, flag=flag, first_map=first_map, prefix=prefix,
                                               initial_capacity=0, asm_flag=0)
        layout, trampolines = tuple(layout), tuple(trampolines)
        remaining = fixture_rows(flag + 1, 4)
        probe.seed_relocations(0xC0, remaining)
        check((layout, trampolines, remaining), (0, 0x81281A2B, 0xFFFFFFFF), (None, prior_record[0]), capacity)
        totals["native_layout_and_trampoline_rows"] += len(layout) + len(trampolines)
    for length, capacity, earlier_mode in product((0, 1, 3, 9, 20), (16, 0x400), range(4)):
        probe.cursor, probe.allocations = HEAP, {}
        rows = tuple(fixture_rows(max(0, length - i), i * 3) for i in range(3))
        for slot, vector in zip(VECTOR_ORDER, rows, strict=True):
            probe.seed_relocations(slot, vector)
        words = tuple((i * 0x9F2A4CEB) & 0xFFFFFFFF for i in range(length))
        earlier = tuple(row if earlier_mode & (1 << i) else None for i, row in enumerate(prior_record))
        check(rows, words, earlier, capacity)
    return dict(**totals, serialized_payload_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
