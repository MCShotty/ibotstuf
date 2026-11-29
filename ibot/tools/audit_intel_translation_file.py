"""Replay the original translation file's header, framing and compression boundary."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP,
)

from ibot.reference.translation_metadata import TranslationFile, read_translation_file
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_relocation_serialization import ARENA, vtable_class
from .audit_intel_translation_metadata import VECTOR_ORDER, TranslationMetadataProbe, fixture_rows
from .audit_intel_x86_shortening import map_ranges


PREPARE, PREPARED = 0xC62E1, 0xC6543
WRITE, FLUSH = 0xC660E, 0xC681D
HEADER, STREAM, READ_HEADER, UNCOMPRESS = 0x1EC3698, 0x1EC3578, 0x985A0, 0x539E0
COMPRESSOR, IDENTITY, METADATA = 0x1EC2A28, 0x1EC2C88, 0x1EC2D28
RESULT, READER, OUTPUT = ARENA + 0x580, ARENA + 0x600, ARENA + 0x700
VTABLES = {HEADER: 4, STREAM: 3, COMPRESSOR: 4, IDENTITY: 4, METADATA: 3, 0x1EC2D48: 1,
           0x1EC2DB8: 1, 0x1EC3788: 3}
CALLBACKS = (0x1EC35B0, 0x1EC35D0)
RANGES = {
    "prepare_translation_header": (PREPARE, PREPARED),
    "append_header_and_compressed_payload": (WRITE, FLUSH),
    "serialize_fixed_header": (0x97550, 0x97782),
    "serialize_image_header": (0x996D0, 0x9A037),
    "serialize_image_header_sections": (0x9AE50, 0x9B8B0),
    "append_stream_bytes": (0x9A8E0, 0x9AD10),
    "release_section_vectors": (0x9AD10, 0x9AE42),
    "release_section_storage": (0x9A700, 0x9A840),
    "stream_data_and_size": (0x98060, 0x98080),
    "release_stream_object": (0x97F50, 0x98060),
    "release_string_stream": (0x9B9D0, 0x9BA80),
    "serialize_identity": (0x588E0, 0x5920B),
    "finish_identity_buffer": (0x5920B, 0x59400),
    "identity_root_and_wrapper": (0x5A060, 0x5A290),
    "release_flatbuffer_root": (0x59770, 0x59980),
    "flatbuffer_data_and_size": (0x59C60, 0x59D80),
    "release_identity_table": (0x5A8F0, 0x5A92B),
    "copy_identity_storage": (0x5AAB0, 0x5AC20),
    "move_identity_storage": (0x5A9E0, 0x5AAB0),
    "copy_native_string": (0x360F0, 0x361FE),
    "release_byte_vector": (0x342C0, 0x34330),
    "resize_byte_vector": (0x34330, 0x344FD),
    "compress_size_and_payload": (0x53870, 0x53C80),
    "deserialize_image_header": (READ_HEADER, 0x98731),
    "deserialize_header_sections": (0x98990, 0x99650),
    "deserialize_identity": (0x59400, 0x59770),
    "empty_header_section": (0x3A130, 0x3A133),
    "release_serialized_wrapper": (0x370E0, 0x37120),
}
CABINET = {
    0x1752420: (0x1FCA638, 35, "close_compressor"),
    0x1752430: (0x1FCA640, 45, "close_decompressor"),
    0x1752440: (0x1FCA648, 33, "compress_data"),
    0x1752450: (0x1FCA650, 30, "create_compressor"),
    0x1752460: (0x1FCA658, 40, "create_decompressor"),
    0x1752470: (0x1FCA660, 43, "decompress_data"),
    0x1752480: (0x1FCA668, 31, "set_compression_level"),
}
IAT, HANDLE = 0x1FCA4F8, 0x7182
RTTI_CAST, GET_LAST_ERROR = 0x16EE068, 0x1FCA048
IMPORT_STUBS = {"stream_cast": RTTI_CAST, "get_last_error": 0x1752490, "write_bytes": 0x17524A0}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, {
        **RANGES, "cabinet_import_thunks": (0x1752420, 0x1752490),
    })
    base = image.OPTIONAL_HEADER.ImageBase
    assert [(rva, vtable_class(image, rva)) for rva in (HEADER, COMPRESSOR, IDENTITY)] == [
        (HEADER, ".?AVImageBTedFileHeader@@"), (COMPRESSOR, ".?AVWinCompressor@@"),
        (IDENTITY, ".?AVImageIdentity@@"),
    ]
    assert struct.unpack("<4Q", read_rva(image, HEADER, 32))[2:] == (base + 0x996D0, base + READ_HEADER)
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    cabinet = next(entry for entry in image.DIRECTORY_ENTRY_IMPORT if entry.dll.lower() == b"cabinet.dll")
    imported = {item.address - base: item.ordinal for item in cabinet.imports}
    for entry, (slot, ordinal, _) in CABINET.items():
        assert rip_target(instructions[entry], 0) == slot and imported[slot] == ordinal
    assert rip_target(instructions[0xC6385], 1) == COMPRESSOR
    assert rip_target(instructions[0xC6482], 1) == HEADER
    assert instructions[0xC641E].operands[1].imm == 0x4464C4741
    assert instructions[0xC6396].operands[1].imm == 0x200000004
    assert instructions[0xC653E].op_str == "0x996d0"
    assert rip_target(instructions[0xC665D], 1) == rip_target(instructions[0xC675F], 1) == IAT
    names = {item.address - base: item.name for entry in image.DIRECTORY_ENTRY_IMPORT for item in entry.imports}
    assert names[IAT] == b"WriteFile" and names[GET_LAST_ERROR] == b"GetLastError"
    return dict(ranges=ranges, cabinet_imports=CABINET,
                synthetic_services=["runtime allocations and byte copying", "checked stream RTTI cast",
                                    "Windows Cabinet compression and decompression", "in-memory WriteFile"])


class TranslationFileProbe(TranslationMetadataProbe):
    code_ranges = {**TranslationMetadataProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        slices = [(addr, addr + count * 8) for addr, count in VTABLES.items()]
        slices.extend((addr, addr + 32) for addr in CALLBACKS)
        map_ranges(self.machine, image, slices, UC_PROT_READ)
        base = image.OPTIONAL_HEADER.ImageBase
        for addr, end in slices:
            values = self.get(addr, f"{(end - addr) // 8}Q")
            self.put(addr, f"{len(values)}Q", *(value - base for value in values))
        self.machine.mem_map(IAT & -0x1000, 0x1000, UC_PROT_READ)
        self.put(IAT, "Q", IMPORT_STUBS["write_bytes"])
        self.put(GET_LAST_ERROR, "Q", IMPORT_STUBS["get_last_error"])
        for page in {RTTI_CAST & -0x1000, 0x1752000}:
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for name, rva in (*IMPORT_STUBS.items(), *((row[2], entry) for entry, row in CABINET.items())):
            self.machine.mem_write(rva, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, getattr(self, name), begin=rva, end=rva)

    def stream_cast(self, uc, address, size, data):
        pointer, _, source, target = self.arguments()
        assert (source, target, self.get(pointer, "Q")[0]) in (
            (0x21EDB20, 0x21ED530, STREAM), (0x21EDC40, 0x21ED4B0, 0x1EC3530),
        )
        uc.reg_write(UC_X86_REG_RAX, pointer)

    def arguments(self):
        return tuple(self.machine.reg_read(register) for register in
                     (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9))

    def create_compressor(self, uc, address, size, data):
        algorithm, parameters, output, _ = self.arguments()
        assert algorithm == 4 and parameters == 0
        self.cabinet_events.append("create_compressor")
        self.put(output, "Q", HANDLE)
        uc.reg_write(UC_X86_REG_RAX, 1)

    def create_decompressor(self, uc, address, size, data):
        algorithm, parameters, output, _ = self.arguments()
        assert algorithm == 4 and parameters == 0
        self.cabinet_events.append("create_decompressor")
        self.put(output, "Q", HANDLE)
        uc.reg_write(UC_X86_REG_RAX, 1)

    def set_compression_level(self, uc, address, size, data):
        handle, kind, value, length = self.arguments()
        assert (handle, kind, self.get(value, "I")[0], length) == (HANDLE, 2, 0, 4)
        self.cabinet_events.append("set_level")
        uc.reg_write(UC_X86_REG_RAX, 1)

    def compress_data(self, uc, address, size, data):
        handle, source, length, target = self.arguments()
        capacity, written = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x28, "2Q")
        assert handle == HANDLE and bytes(uc.mem_read(source, length)) == self.uncompressed
        self.cabinet_events.append("compress" if target else "query")
        if target:
            assert capacity == len(self.compressed) + 37
            uc.mem_write(target, self.compressed)
            self.put(written, "Q", len(self.compressed))
        else:
            assert capacity == 0
            self.put(written, "Q", len(self.compressed) + 37)
        uc.reg_write(UC_X86_REG_RAX, int(bool(target)))

    def decompress_data(self, uc, address, size, data):
        handle, source, length, target = self.arguments()
        capacity, written = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x28, "2Q")
        assert handle == HANDLE and capacity == len(self.uncompressed)
        assert bytes(uc.mem_read(source, length)) == self.compressed
        self.cabinet_events.append("decompress")
        uc.mem_write(target, self.uncompressed)
        self.put(written, "Q", capacity - self.short_decompression)
        uc.reg_write(UC_X86_REG_RAX, 1)

    def close_compressor(self, uc, address, size, data):
        assert self.arguments()[0] == HANDLE
        self.cabinet_events.append("close_compressor")
        uc.reg_write(UC_X86_REG_RAX, 1)

    def close_decompressor(self, uc, address, size, data):
        assert self.arguments()[0] == HANDLE
        self.cabinet_events.append("close_decompressor")
        uc.reg_write(UC_X86_REG_RAX, 1)

    def get_last_error(self, uc, address, size, data):
        assert self.cabinet_events[-1] == "query"
        uc.reg_write(UC_X86_REG_RAX, 122)

    def write_bytes(self, uc, address, size, data):
        handle, source, length, written = self.arguments()
        assert handle == HANDLE and length == 4096 and source == FRAME + 0x29
        assert self.get(uc.reg_read(UC_X86_REG_RSP) + 0x28, "Q") == (0,)
        self.chunks.append(bytes(uc.mem_read(source, length)))
        self.put(written, "I", length)
        uc.reg_write(UC_X86_REG_RAX, 1)

    def put_string(self, address, value):
        code = value + b"\0"
        self.put(address + 0x10, "2Q", len(value), max(15, len(value)))
        if len(value) >= 16:
            location = self.reserve(len(code))
            self.put(address, "Q", location)
        else:
            location = address
        self.machine.mem_write(location, code)

    def get_string(self, address):
        length, capacity = self.get(address + 0x10, "2Q")
        assert length <= capacity
        pointer = self.get(address, "Q")[0] if capacity >= 16 else address
        return bytes(self.machine.mem_read(pointer, length))

    def prepare(self, rows, words, kind, identity, strings, compressed):
        self.cursor, self.allocations = HEAP, {}
        self.machine.mem_write(FRAME, bytes(0x1380))
        for slot, vector in zip(VECTOR_ORDER, rows, strict=True):
            self.seed_relocations(slot, vector)
        # The next span starts at the metadata replay's stop address.
        self.machine.ctl_flush_tb()
        self.uncompressed = self.serialize(rows, words, (None, None), 0x400)
        return self.prepare_header(kind, identity, strings, compressed)

    def prepare_header(self, kind, identity, strings, compressed):
        builder, = self.get(FRAME + 0x1288, "Q")
        self.put(builder, "Q", METADATA)
        self.put(FRAME + 0x1260, "3Q", 0, 0, 0)
        self.put(FRAME + 0x11F8, "I", kind)
        if kind == 1:
            self.machine.mem_write(FRAME + 0x11FC, identity)
        else:
            payload = self.reserve(64)
            self.machine.mem_write(payload, identity)
            self.put(FRAME + 0x1210, "3Q", payload, payload + 64, payload + 64)
        self.put_string(FRAME + 0x1230, strings[0])
        self.put_string(FRAME + 0x11B0, strings[1])
        self.cabinet_events = []
        self.compressed = compressed
        self.run_span(PREPARE, PREPARED, instruction_limit=700_000)
        assert self.cabinet_events == ["create_compressor", "query", "close_compressor",
                                       "create_compressor", "set_level", "compress", "close_compressor"]
        stream, = self.get(FRAME + 0x1250, "Q")
        start, end, limit = self.get(stream + 8, "3Q")
        assert start < end <= limit
        return bytes(self.machine.mem_read(start, end - start))

    def write(self):
        self.chunks = []
        self.put(FRAME + 0x20, "Q", HANDLE)
        self.put(FRAME + 0x1030, "Q", 0)
        self.run_span(WRITE, FLUSH)
        remainder, = self.get(FRAME + 0x1030, "Q")
        assert remainder < 4096
        return b"".join(self.chunks) + bytes(self.machine.mem_read(FRAME + 0x29, remainder))

    def read(self, header):
        result = self.reserve(0xC8)
        buffer = self.reserve(len(header))
        self.machine.mem_write(buffer, header)
        self.put(READER, "3Q", 0x1EC3530, buffer, len(header))
        assert self.invoke(READ_HEADER, result, READER) & 0xFF == 1
        return result

    def uncompress(self, framed, *, short_decompression=False):
        source = self.reserve(len(framed))
        self.machine.mem_write(source, framed)
        self.put(OUTPUT, "3Q", 0, 0, 0)
        self.short_decompression = short_decompression
        compressor, = self.get(FRAME + 0x1290, "Q")
        valid = bool(self.invoke(UNCOMPRESS, compressor, source, len(framed), OUTPUT) & 0xFF)
        start, end = self.get(OUTPUT, "2Q")
        return valid, bytes(self.machine.mem_read(start, end - start)) if start else b""


def compare(image):
    probe = TranslationFileProbe(image)
    digest = hashlib.sha256()
    totals = dict(files=0, native_header_reads=0, native_decompressions=0,
                  bytes_written=0, full_buffer_writes=0, length_checks=0)
    names = (
        (b"", b""), (b"short", b"slightly longer-than-inline string"),
        (b"1234567", b"12345678"), (bytes(range(16)), bytes(range(15))),
        (b"long" * 1026, bytes(range(128))),
    )
    for kind, strings, count, size in product((1, 2), names, (0, 7, 22), (1, 81, 4072, 8201)):
        rows = tuple(fixture_rows(max(0, count - i), 3 * i) for i in range(3))
        words = tuple(0xFFC00000 + i for i in range(count))
        identity = (bytes(range(16)) + (bytes(4) if count == 0 else bytes(range(16, 20)))
                    if kind == 1 else bytes(range(64)))
        compressed = hashlib.shake_256(struct.pack("<3I", kind, count, size)).digest(size)
        header = probe.prepare(rows, words, kind, identity, strings, compressed)
        file_data = probe.write()
        framed = struct.pack("<2I", size, len(probe.uncompressed)) + compressed
        assert file_data == header + framed
        assert len(probe.chunks) == len(file_data) // 4096
        assert read_translation_file(file_data) == TranslationFile(
            len(header), len(probe.uncompressed), 3, b"1125" + bytes(4), b"b406088059895db4",
            1, kind, identity, strings, compressed,
        )
        result = probe.read(header)
        assert probe.get(result + 0xC, "2I") == (4, 0)
        assert probe.get(result + 0x18, "3Q") == (len(probe.uncompressed), len(framed), 3)
        assert probe.get(result + 0x48, "H") == (1,)
        assert probe.get(result + 0x58, "I") == (kind,)
        if kind == 1:
            assert bytes(probe.machine.mem_read(result + 0x5C, 20)) == identity
        else:
            start, end, _ = probe.get(result + 0x70, "3Q")
            assert end - start == 64 and bytes(probe.machine.mem_read(start, 64)) == identity
        assert tuple(probe.get_string(result + offset) for offset in (0x88, 0xA8)) == strings
        assert probe.uncompress(framed) == (True, probe.uncompressed)
        assert probe.cabinet_events[-3:] == ["create_decompressor", "decompress", "close_decompressor"]
        if count == 7:
            assert not probe.uncompress(framed, short_decompression=True)[0]
            for invalid in (framed[:7], framed[:-1], framed + b"\0"):
                before = len(probe.cabinet_events)
                assert probe.uncompress(invalid) == (False, b"")
                assert len(probe.cabinet_events) == before
                try:
                    read_translation_file(header + invalid)
                except ValueError:
                    pass
                else:
                    raise AssertionError("Invalid translation payload was accepted")
            totals["length_checks"] += 4
        digest.update(struct.pack("<I", len(file_data)))
        digest.update(file_data)
        totals["files"] += 1
        totals["native_header_reads"] += 1
        totals["native_decompressions"] += 1
        totals["bytes_written"] += len(file_data)
        totals["full_buffer_writes"] += len(probe.chunks)
    return dict(**totals, framed_files_sha256=digest.hexdigest())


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
