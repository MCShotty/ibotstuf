"""Replay how Intel preserves relocation rows in translation-image metadata."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE

from .audit_intel_function_data import LABELS, TARGETS, FunctionData
from .audit_intel_function_data_emission import FIXUP_VTABLE, WRITER, FunctionDataEmissionProbe
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


WRITE_TABLE, WRITE_ROOT, READ_TABLE = 0xD0F80, 0xD09D0, 0xD1510
SERIALIZED_ROW_VTABLE, ROW_DESTROY, BUFFER_ALLOCATE = 0x1EC4660, 0x5A8F0, 0x3BA338
WRITE_DISPATCH, READ_DISPATCH = 0x1ECE068, 0x1ECE084
CALLBACKS = {0xF0: (0x1EC4C38, 0xD37F0), 0xD8: (0x1EC4D18, 0xD3700), 0xC0: (0x1EC4DB8, 0xD35F0)}
RANGES = {
    "serialize_root": (WRITE_ROOT, 0xD0B1D),
    "serialize_relocation_table": (WRITE_TABLE, 0xD12E4),
    "deserialize_relocation_table": (READ_TABLE, 0xD16AE),
    "append_64_bit_field": (0xD1370, 0xD143D),
    "append_32_bit_field": (0xD1440, 0xD1509),
    "reserve_flatbuffer_space": (0x59980, 0x59B3C),
    "finish_flatbuffer_table": (0x59D80, 0x5A05A),
    "finish_flatbuffer_root": (0xD0C60, 0xD0F7F),
    "compare_vtable_bytes": (0x172C660, 0x172C727),
    "destroy_serialized_row": (ROW_DESTROY, 0x5A92B),
    "serialize_layout_relocation": (0xD37F0, 0xD3874),
    "serialize_trampoline_relocation": (0xD3700, 0xD3784),
    "serialize_third_relocation_vector": (0xD35F0, 0xD3674),
}
ARENA = 0x5100000
ROW, RESULT, READER, DECODED, CALLBACK, INDEX, BUILDER_POINTER = (
    ARENA + offset for offset in (0, 0x80, 0x100, 0x180, 0x240, 0x300, 0x380)
)
FIELD_TYPES = ("B", "B", "B", "I", "I", "I", "Q")
ROW_STORAGE = "6IQ"


def vtable_class(image, vtable):
    preferred = image.OPTIONAL_HEADER.ImageBase
    locator = struct.unpack("<Q", read_rva(image, vtable - 8, 8))[0] - preferred
    signature, base_offset, _, descriptor, _, self_rva = struct.unpack("<6I", read_rva(image, locator, 24))
    assert signature == 1 and base_offset == 0 and self_rva == locator
    return image.get_string_at_rva(descriptor + 16).decode("ascii")


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    preferred = image.OPTIONAL_HEADER.ImageBase
    assert vtable_class(image, FIXUP_VTABLE) == ".?AVRelocation@@"
    methods = tuple(address - preferred for address in struct.unpack("<4Q", read_rva(image, FIXUP_VTABLE, 32)))
    assert methods[1:] == (WRITE_TABLE, WRITE_ROOT, READ_TABLE)
    assert vtable_class(image, SERIALIZED_ROW_VTABLE).startswith(".?AV?$FlatBuffersSerializedObject@URelocation@")
    assert struct.unpack("<Q", read_rva(image, SERIALIZED_ROW_VTABLE, 8))[0] - preferred == ROW_DESTROY
    assert rip_target(instructions[0xD0FAC], 1) == WRITE_DISPATCH
    assert rip_target(instructions[0xD1541], 1) == READ_DISPATCH
    assert rip_target(instructions[0xD126F], 1) == SERIALIZED_ROW_VTABLE
    callbacks = {}
    for offset, (table, entry) in CALLBACKS.items():
        name = vtable_class(image, table)
        assert "SerializeTranslationImageInformation@TranslationImageInformation" in name
        assert struct.unpack("<Q", read_rva(image, table + 16, 8))[0] - preferred == entry
        callbacks[hex(offset)] = dict(rtti=name, vtable=table, entry=entry)
    dispatch = {
        hex(table): [hex(table + delta) for delta in struct.unpack("<7i", read_rva(image, table, 28))]
        for table in (WRITE_DISPATCH, READ_DISPATCH)
    }
    return dict(ranges=ranges, relocation_class="Relocation", dispatch=dispatch,
                metadata_callbacks=callbacks, synthetic_inputs=["standalone scalar rows", "initial shared builder",
                                                                 "runtime allocation and byte movement"])


def buffer_fields(data, table):
    relative, = struct.unpack_from("<i", data, table)
    vtable = table - relative
    length, object_size = struct.unpack_from("<HH", data, vtable)
    assert 0 <= vtable <= len(data) - length and 4 <= length <= 18 and length % 2 == 0
    assert 4 <= object_size <= len(data) - table
    fields = []
    for index, kind in enumerate(FIELD_TYPES):
        slot = 4 + index * 2
        offset = struct.unpack_from("<H", data, vtable + slot)[0] if slot < length else 0
        if offset:
            width = struct.calcsize("<" + kind)
            assert 4 <= offset <= object_size - width
            value, = struct.unpack_from("<" + kind, data, table + offset)
            assert value != 0
        else:
            value = 0
        fields.append(value)
    return tuple(fields), length


class RelocationSerializationProbe(FunctionDataEmissionProbe):
    code_ranges = {**FunctionDataEmissionProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        map_ranges(self.machine, image, ((WRITE_DISPATCH, READ_DISPATCH + 28),), UC_PROT_READ)
        self.put(FIXUP_VTABLE + 8, "3Q", WRITE_TABLE, WRITE_ROOT, READ_TABLE)
        self.put(SERIALIZED_ROW_VTABLE, "Q", ROW_DESTROY)
        self.machine.mem_write(BUFFER_ALLOCATE, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.allocate, begin=BUFFER_ALLOCATE, end=BUFFER_ALLOCATE)

    def view(self, builder):
        length, = self.get(builder + 0x38, "I")
        address, = self.get(builder + 0x48, "Q")
        assert 0 < length < 0x8000
        return address, bytes(self.machine.mem_read(address, length))

    def decode(self, address):
        self.put(READER + 8, "Q", address)
        self.machine.mem_write(DECODED, b"\xff" * 40)
        assert self.invoke(READ_TABLE, DECODED, READER) & 0xFF == 1
        return self.get(DECODED + 8, ROW_STORAGE)

    def standalone(self, fields):
        self.cursor, self.allocations = HEAP, {}
        self.put(ROW, "Q" + ROW_STORAGE, FIXUP_VTABLE, *fields)
        self.invoke(WRITE_ROOT, ROW, RESULT)
        builder, = self.get(RESULT, "Q")
        address, data = self.view(builder)
        table, = struct.unpack_from("<I", data)
        assert 4 <= table <= len(data) - 4
        actual, length = buffer_fields(data, table)
        assert self.decode(address + table) == fields
        return actual, length, data

    def metadata_rows(self, expected_by_vector, *, initial_capacity):
        builder = self.reserve(0x88)
        self.put(builder + 0x18, "Q", initial_capacity)
        self.put(builder + 0x20, "I", 0x7FFFFFFF)
        self.put(builder + 0x28, "Q", 8)
        self.put(builder + 0x70, "QH", 1, 0x100)
        self.put(BUILDER_POINTER, "Q", builder)
        indices = []
        for offset, expected in expected_by_vector.items():
            callback_table, entry = CALLBACKS[offset]
            self.put(CALLBACK, "3Q", callback_table, WRITER, BUILDER_POINTER)
            for i, fields in enumerate(expected):
                self.put(INDEX, "Q", i)
                self.invoke(entry, CALLBACK, RESULT, INDEX)
                backwards, = self.get(RESULT, "I")
                indices.append((backwards, fields))
        address, data = self.view(builder)
        for backwards, fields in indices:
            table = len(data) - backwards
            actual, _ = buffer_fields(data, table)
            assert actual == fields and self.decode(address + table) == fields
        return data, len(indices)


def compare(image):
    probe = RelocationSerializationProbe(image)
    payloads = (
        (0, 0, 0, 0), (1, 0x80, 0x200, 0), (0xFFFFFFFF, 0x80000000, 1, (1 << 64) - 1),
        (0, 0, 0xFFFFFFFF, 0x0102030405060708),
    )
    digest = hashlib.sha256()
    standalone = 0
    for kind, category, flag, payload in product(range(7), range(2), range(2), payloads):
        fields = (kind, category, flag, *payload)
        actual, vtable_length, data = probe.standalone(fields)
        highest = max((i for i, value in enumerate(fields) if value), default=-1)
        assert actual == fields and vtable_length == 4 + 2 * (highest + 1)
        digest.update(struct.pack("<I", len(data)))
        digest.update(data)
        standalone += 1

    records = (
        FunctionData(3, TARGETS, LABELS),
        FunctionData(1, TARGETS, LABELS + 0x40),
        FunctionData(1, TARGETS + 0x100, LABELS + 0x80),
        FunctionData(3, TARGETS + 0x200, LABELS + 0xC0),
    )
    metadata = native_rows = buffers = 0
    cases = product((0, 1), (False, True), (0, 7), (16, 0x400))
    for flag, first_map, prefix, capacity in cases:
        *_, existing_normal, existing_trampolines, _ = probe.emit(
            records, flag=flag, first_map=first_map, prefix=prefix, initial_capacity=0, asm_flag=0,
        )
        remaining = (4, 0, 1, 0x100, 0x280, 0x1000, 0xDEADBEEF)
        storage = probe.reserve(40)
        probe.put(storage, "Q" + ROW_STORAGE, FIXUP_VTABLE, *remaining)
        probe.put(WRITER + 0xC0, "3Q", storage, storage + 40, storage + 40)
        data, rows = probe.metadata_rows(
            {0xF0: existing_normal, 0xD8: existing_trampolines, 0xC0: (remaining,)}, initial_capacity=capacity,
        )
        digest.update(struct.pack("<I", len(data)))
        digest.update(data)
        buffers += 1
        metadata += rows
        native_rows += len(existing_normal) + len(existing_trampolines)
    return dict(standalone_round_trips=standalone, shared_metadata_buffers=buffers, metadata_rows=metadata,
                native_fixup_rows=native_rows, serialized_payload_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
