"""Round-trip native Intel function metadata records through the original FlatBuffers codec."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_READ

from ..reference.translation_metadata import _fields, _target
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_relocation_serialization import DECODED, READER, RESULT, ROW, ROW_DESTROY, WRITE_ROOT, vtable_class
from .audit_intel_thunk_function_records import DESTRUCTOR, RECORD_SIZE, VTABLE, FunctionRecordProbe, fixtures
from .audit_intel_translation_metadata import TranslationMetadataProbe
from .audit_intel_x86_shortening import map_ranges


WRITE_FUNCTION, READ_FUNCTION, SERIALIZED_FUNCTION = 0xD16B0, 0xD1C70, 0x1EC47E0
FUNCTION_WIDTHS = (4, 4, 1, 1) + (4,) * 12
RANGES = {
    "serialize_function_information_table": (WRITE_FUNCTION, 0xD19BA),
    "append_flatbuffer_name": (0xD1A40, 0xD1BB4),
    "deserialize_function_information_table": (READ_FUNCTION, 0xD2009),
    "make_owned_name_from_flatbuffer_string": (0xA0B90, 0xA0C56),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    methods = tuple(value - base for value in struct.unpack("<4Q", read_rva(image, VTABLE, 32)))
    assert methods == (DESTRUCTOR, WRITE_FUNCTION, WRITE_ROOT, READ_FUNCTION)
    assert vtable_class(image, SERIALIZED_FUNCTION) == (
        ".?AV?$FlatBuffersSerializedObject@UTranslationFunctionInformation@flatbuffers@ibtpgo@@@@"
    )
    assert rip_target(code[0xD194C], 1) == SERIALIZED_FUNCTION
    for site, operands in (
        (0xD1716, "eax, byte ptr [rcx + 0x30]"), (0xD1832, "dx, 4"),
        (0xD1822, "dx, 6"), (0xD190A, "word ptr [rax + 4], 8"),
        (0xD1895, "word ptr [rax + 4], 0xa"), (0xD1DC0, "byte ptr [rsi + 0x30], cl"),
        (0xD1DD9, "ecx, 9"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


def read_table(data, table):
    fields = _fields(data, table, FUNCTION_WIDTHS)
    name = _target(data, fields[1])
    assert name is not None
    name_length, = struct.unpack_from("<I", data, name)
    end = name + 4 + name_length
    assert end < len(data) and data[end] == 0
    raw = tuple(int.from_bytes(data[field:field + width], "little") if field is not None else 0
                for index, (field, width) in enumerate(zip(fields, FUNCTION_WIDTHS, strict=True)) if index != 1)
    return (raw[0], data[name + 4:end], *raw[1:]), fields


class FunctionInformationProbe(TranslationMetadataProbe):
    code_ranges = {**TranslationMetadataProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, ((VTABLE, VTABLE + 32), (SERIALIZED_FUNCTION, SERIALIZED_FUNCTION + 8)),
                   UC_PROT_READ, reuse_pages=True)
        self.put(VTABLE, "4Q", DESTRUCTOR, WRITE_FUNCTION, WRITE_ROOT, READ_FUNCTION)
        self.put(SERIALIZED_FUNCTION, "Q", ROW_DESTROY)

    def seed(self, offset, name, thunk, kind, words):
        entry = bytearray(RECORD_SIZE)
        struct.pack_into("<QI", entry, 0, VTABLE, offset)
        if len(name) >= 16:
            pointer = self.reserve(len(name) + 1)
            self.machine.mem_write(pointer, name + b"\0")
            struct.pack_into("<Q8x2Q", entry, 0x10, pointer, len(name), len(name))
        else:
            struct.pack_into("<16s2Q", entry, 0x10, name, len(name), 15)
        struct.pack_into("<B3xI12I", entry, 0x30, thunk, kind, *words)
        return entry

    def decode_function(self, address):
        self.put(READER + 8, "Q", address)
        self.machine.mem_write(DECODED, b"\xff" * RECORD_SIZE)
        self.put(DECODED + 0x10, "16s2Q", bytes(16), 0, 15)
        accepted = self.invoke(READ_FUNCTION, DECODED, READER) & 0xFF
        offset, = self.get(DECODED + 8, "I")
        raw, length, capacity = self.get(DECODED + 0x10, "16s2Q")
        name = raw[:length] if capacity < 16 else bytes(self.machine.mem_read(struct.unpack_from("<Q", raw)[0], length))
        thunk, kind, *words = self.get(DECODED + 0x30, "B3xI12I")
        return bool(accepted), (offset, name, thunk, kind, *words)

    def round_trip(self, entry, expected):
        self.machine.mem_write(ROW, bytes(entry))
        self.invoke(WRITE_ROOT, ROW, RESULT)
        builder, = self.get(RESULT, "Q")
        address, data = self.view(builder)
        table, = struct.unpack_from("<I", data)
        actual, fields = read_table(data, table)
        assert actual == expected
        assert (fields[2] is not None) == bool(expected[2]) and (fields[3] is not None) == bool(expected[3])
        accepted, decoded = self.decode_function(address + table)
        assert accepted == (expected[3] < 9)
        prefix = (expected[0], expected[1], int(bool(expected[2])), expected[3])
        assert decoded[:4] == prefix
        if accepted:
            assert decoded[4:] == expected[4:]
        return data, accepted


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    writer, reader = FunctionRecordProbe(image), FunctionInformationProbe(image)
    function_fixture = fixtures()
    digest = hashlib.sha256()
    counts = dict(writer_records=0, constructed_records=0, rejected_kinds=0)
    for capacity in (0, 1, 4, 12):
        result = writer.replay(capacity, *function_fixture)
        begin, = writer.get(writer.writer + 0x60, "Q")
        for index, (offset, thunk) in enumerate(result["records"]):
            entry = writer.machine.mem_read(begin + index * RECORD_SIZE, RECORD_SIZE)
            reader.cursor, reader.allocations = HEAP, {}
            data, accepted = reader.round_trip(entry, (offset, b"", thunk, 0, *([0] * 12)))
            assert accepted
            digest.update(struct.pack("<I", len(data)) + data)
            counts["writer_records"] += 1
    word_sets = ((0,) * 12, tuple((index * 0x1020304) & 0xFFFFFFFF for index in range(1, 13)))
    names = (b"", b"short", b"long-function-name-recording")
    for name, thunk, kind, words in product(names, (0, 1, 255), (*range(9), 9, 255), word_sets):
        reader.cursor, reader.allocations = HEAP, {}
        offset = 0 if words == word_sets[0] else 0xF1020304
        expected = (offset, name, thunk, kind, *words)
        entry = reader.seed(offset, name, thunk, kind, words)
        data, accepted = reader.round_trip(entry, expected)
        digest.update(struct.pack("<I", len(data)) + data)
        counts["constructed_records"] += 1
        counts["rejected_kinds"] += not accepted
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, comparison=counts, serialized_payload_sha256=digest.hexdigest(),
                fields=dict(original_offset=4, name=6, thunk_eligible=8, kind=10, other_words=list(range(12, 36, 2))),
                fixtures=["standalone builder and reader", "full native writer records and constructed scalar controls",
                          "runtime allocation, zeroing and copying services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
