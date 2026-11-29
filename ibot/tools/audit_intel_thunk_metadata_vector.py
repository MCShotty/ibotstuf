"""Verify Intel's function metadata vector inside the finalized translation metadata."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_READ

from ..reference.translation_metadata import _fields, _target, _vector, read_translation_relocations
from .audit_intel_function_data_emission import WRITER
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_relocation_serialization import vtable_class
from .audit_intel_thunk_function_records import RECORD_SIZE, FunctionRecordProbe, fixtures
from .audit_intel_thunk_function_serialization import FunctionInformationProbe, read_table
from .audit_intel_translation_metadata import DESTROY_CALLBACK, FINISHED, fixture_rows
from .audit_intel_x86_shortening import map_ranges


START, TABLE_READY = 0xC589B, 0xC5E9D
CALLBACK_VTABLE, CALLBACK = 0x1EC4B58, 0xD38E0
RANGES = {
    "serialize_native_function_vector_and_related_arrays": (START, TABLE_READY),
    "serialize_one_function_record_in_the_vector": (CALLBACK, 0xD395E),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    assert "SerializeTranslationImageInformation@TranslationImageInformation" in vtable_class(image, CALLBACK_VTABLE)
    callback = struct.unpack("<Q", read_rva(image, CALLBACK_VTABLE + 16, 8))[0] - base
    destroy = struct.unpack("<Q", read_rva(image, CALLBACK_VTABLE + 32, 8))[0] - base
    assert (callback, destroy) == (CALLBACK, DESTROY_CALLBACK)
    assert rip_target(code[0xC58B5], 1) == CALLBACK_VTABLE
    for site, operands in (
        (0xC58EC, "rsi, qword ptr [rax + 0x60]"), (0xC58F0, "rdi, qword ptr [rax + 0x68]"),
        (0xC5A0D, "qword ptr [rax + 0x10]"), (0xD3925, "rdx, rdx, 0x68"),
        (0xD3938, "qword ptr [rax + 8]"), (0xC5E02, "dx, 6"),
        (0xC5E91, "0x59d80"), (0xC5E96, "qword ptr [rbp + 0x1298], rax"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class FunctionVectorProbe(FunctionInformationProbe):
    code_ranges = {**FunctionInformationProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, ((CALLBACK_VTABLE, CALLBACK_VTABLE + 40),), UC_PROT_READ, reuse_pages=True)
        self.put(CALLBACK_VTABLE + 16, "Q", CALLBACK)
        self.put(CALLBACK_VTABLE + 32, "Q", DESTROY_CALLBACK)

    def writer_vector(self, offset, content):
        address = self.reserve(len(content)) if content else 0
        end = address + len(content)
        if content:
            self.machine.mem_write(address, bytes(content))
        self.put(WRITER + offset, "3Q", address, end, end)

    def compose(self, records, expected, capacity, extra):
        self.cursor, self.allocations = HEAP, {}
        builder = self.reserve(0x88)
        self.put(builder + 0x18, "Q", capacity)
        self.put(builder + 0x20, "I", 0x7FFFFFFF)
        self.put(builder + 0x28, "Q", 8)
        self.put(builder + 0x70, "QH", 1, 0x100)
        self.writer_vector(0x60, records)
        arrays = ((0, 7, 0x100000009), (8,), (0xFFFFFFFFFFFFFFFF, 0x0123456789ABCDEF)) if extra else ((), (), ())
        for field, values in zip((0x78, 0x90, 0xA8), arrays, strict=True):
            self.writer_vector(field, struct.pack(f"<{len(values)}Q", *values))
        relocs = (fixture_rows(2, 1), fixture_rows(1, 2), fixture_rows(3, 3)) if extra else ((), (), ())
        for field, values in zip((0xF0, 0xD8, 0xC0), relocs, strict=True):
            self.seed_relocations(field, values)
        words = (0, 0xFFFFFFFF, 0x1020304) if extra else ()
        self.writer_vector(0x108, struct.pack(f"<{len(words)}I", *words))
        self.put(FRAME + 0x1280, "4Q", 0, builder, WRITER, 0)
        self.put(FRAME + 0x11E8, "Q", 0)
        self.run_span(START, FINISHED, instruction_limit=700_000)
        base, data = self.view(builder)
        table, related_fields = self.check_functions(base, data, expected, records)
        for field, values in zip(related_fields, arrays, strict=True):
            vector = _target(data, field)
            count, = struct.unpack_from("<I", data, vector)
            assert count == len(values) and struct.unpack_from(f"<{count}Q", data, vector + 4) == values
        relocations = read_translation_relocations(data)
        assert relocations.earlier_tables == (None, table) and relocations[1:] == (*relocs, words)
        return data

    def check_functions(self, base, data, expected, records):
        root, = struct.unpack_from("<I", data)
        table = _target(data, _fields(data, root, (4, 4))[1])
        assert table is not None
        _, function_field, *related_fields = _fields(data, table, (4,) * 5)
        function_vector = _target(data, function_field)
        assert function_vector is not None
        entries = tuple(_target(data, offset) for offset in _vector(data, function_vector))
        assert len(entries) == len(expected)
        for index, (entry, (rva, thunk)) in enumerate(zip(entries, expected, strict=True)):
            words = struct.unpack_from("<12I", records, index * RECORD_SIZE + 0x38)
            value = (rva, b"", thunk, 0, *words)
            assert read_table(data, entry)[0] == value
            assert self.decode_function(base + entry) == (True, value)
        return table, related_fields


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    writer, metadata = FunctionRecordProbe(image), FunctionVectorProbe(image)
    controls = fixtures()
    results = []
    for initial in (0, 1, 4, 12):
        emitted = writer.replay(initial, *controls)["records"]
        begin, = writer.get(writer.writer + 0x60, "Q")
        for length, capacity, extra in product((0, 1, len(emitted)), (16, 0x400), (False, True)):
            native = writer.machine.mem_read(begin, RECORD_SIZE * length) if length else b""
            records = emitted[:length]
            data = metadata.compose(native, records, capacity, extra)
            results.append(dict(writer_capacity=initial, builder_capacity=capacity, related_arrays=extra, records=records,
                                size=len(data), sha256=hashlib.sha256(data).hexdigest()))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=results,
                comparison=dict(buffers=len(results), functions=sum(len(row["records"]) for row in results),
                                empty_function_vectors=sum(not row["records"] for row in results)),
                fixtures=["native emitted function records", "three neighboring word arrays and relocation vectors",
                          "builder storage and runtime memory services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
