"""Trace the original cache identity check through decompression and image loading."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RSP

from ..reference.translation_metadata import read_translation_file
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_runtime_relocations import BASE, fixup
from .audit_intel_thunk_function_records import RECORD_SIZE, FunctionRecordProbe, fixtures
from .audit_intel_translation_file import HANDLE, OUTPUT
from .audit_intel_translation_image_loader import ImageVectors
from .audit_intel_translation_metadata_admission import DESTROY, MetadataAdmissionProbe
from .audit_intel_x86_shortening import map_ranges


START, DONE = 0xCC2F4, 0xCC3FB
READ_FILE, READ_IMPORT = 0x1752520, 0x1FCA308
READ_HEADER, FILE_SIZE = 0x1752530, 0x1752540
RANGES = {
    "parse_compare_and_release_the_native_cache_header": (START, DONE),
    "read_and_decompress_an_eligible_cache_payload": (0xCEA04, 0xCEAAF),
    "read_cache_header_through_the_stream_vtable": (0x98080, 0x98315),
    "release_the_header_identity_and_strings": (0x98800, 0x988C7),
    "allocate_the_compressor_object_for_the_cached_payload": (0x43300, 0x4336D),
    "release_the_cached_payload_compressor": (0x53800, 0x5383B),
    "allocate_the_compressed_file_span": (0xC0E80, 0xC0EC5),
    "release_the_compressed_file_span": (0x978B0, 0x978E2),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert rip_target(code[0xCEA42], 0) == READ_IMPORT
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    imports = {entry.address - image.OPTIONAL_HEADER.ImageBase: entry.name
               for library in image.DIRECTORY_ENTRY_IMPORT for entry in library.imports}
    assert imports[READ_IMPORT] == b"ReadFile"
    for site, operands in (
        (0xCC302, "0x98080"), (0xCC30D, "eax, dword ptr [rbp]"), (0xCC331, "xmm1, xmm0"),
        (0xCC34A, "dword ptr [rbp + 0x2fc], eax"), (0xCC37A, "r8, rax"),
        (0xCC37F, "0x172c660"), (0xCC3C1, "rax, r8"), (0xCC3CE, "0x172c660"),
        (0xCC3D7, "dword ptr [rbp + 0x2b8], 3"), (0xCC3E0, "dword ptr [rbp + 0x2bc], 0"),
        (0xCC3F6, "0x98800"), (0xCEA5D, "rbx, qword ptr [rbp + 0x2b0]"),
        (0xCEA90, "qword ptr [rax + 0x10]"), (0x980B6, "qword ptr [rax + 8]"),
        (0x9826E, "0x985a0"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class CacheReuseProbe(MetadataAdmissionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (DONE, DONE + 1)), UC_PROT_READ | UC_PROT_EXEC,
                   reuse_pages=True)
        self.put(READ_IMPORT, "Q", READ_FILE)
        for target, handler in ((READ_FILE, self.read_payload), (READ_HEADER, self.read_header), (FILE_SIZE, self.file_size)):
            self.machine.mem_write(target, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=target, end=target)

    def take_bytes(self, target, count):
        data = self.cache_data[self.file_position:self.file_position + count]
        self.machine.mem_write(target, data)
        self.file_position += len(data)
        return len(data)

    def read_header(self, vm, address, size, data):
        stream, target, count, _ = self.arguments()
        assert stream == FRAME + 0x228 and self.file_position + count <= self.header_size
        self.header_reads.append(count)
        vm.reg_write(UC_X86_REG_RAX, self.take_bytes(target, count))

    def file_size(self, vm, address, size, data):
        assert self.arguments()[0] == FRAME + 0x228
        vm.reg_write(UC_X86_REG_RAX, len(self.cache_data))

    def read_payload(self, vm, address, size, data):
        handle, target, count, result = self.arguments()
        assert handle == HANDLE and self.file_position == self.header_size
        assert self.get(vm.reg_read(UC_X86_REG_RSP) + 0x28, "Q") == (0,)
        self.payload_reads.append(count)
        written = self.take_bytes(target, count - int(self.short_read))
        self.put(result, "I", written)
        vm.reg_write(UC_X86_REG_RAX, 1)

    def prepare_cache(self, records, expected, kind, identity, name, compression):
        self.machine.mem_write(FRAME, bytes(0x1380))
        self.machine.ctl_flush_tb()
        self.uncompressed = self.compose(records, expected, 16, bool(expected))
        payload = hashlib.shake_256(self.uncompressed).digest(67)
        header = self.prepare_header(kind, identity, (b"Synthetic.exe", name), payload)
        data = bytearray(self.write())
        assert data == header + struct.pack("<2I", len(payload), len(self.uncompressed)) + payload
        struct.pack_into("<Q", data, 32, compression)
        return bytes(data)

    def reuse(self, records, expected, kind, identity, name, expected_kind, expected_identity, expected_name,
              compression, short_read, short_decompression):
        self.cache_data = self.prepare_cache(records, expected, kind, identity, name, compression)
        frame = read_translation_file(self.cache_data)
        self.header_size, self.file_position = frame.header_size, 0
        self.short_read, self.short_decompression = short_read, short_decompression
        self.header_reads, self.payload_reads, self.cabinet_events = [], [], []
        self.machine.mem_write(FRAME, bytes(0x430))
        vtable = self.reserve(24)
        self.put(vtable, "3Q", 0, READ_HEADER, FILE_SIZE)
        self.put(FRAME + 0x228, "3Q", vtable, 0, HANDLE)
        self.put(FRAME, "I", expected_kind)
        if expected_kind == 1:
            self.machine.mem_write(FRAME + 4, expected_identity)
        else:
            start = self.reserve(len(expected_identity))
            self.machine.mem_write(start, expected_identity)
            self.put(FRAME + 0x18, "3Q", start, start + len(expected_identity), start + len(expected_identity))
        self.put_string(FRAME + 0xD0, expected_name)
        expected_match = (kind, identity, name, compression) == (expected_kind, expected_identity, expected_name, 3)
        accepted = expected_match and not short_read and not short_decompression
        before = set(self.allocations)
        self.run_span(START, DONE, ((UC_X86_REG_RSI, FRAME + 0xD0),), instruction_limit=700_000)
        assert bool(self.machine.reg_read(UC_X86_REG_RDI) & 0xFF) == accepted
        assert self.header_reads == [72, frame.header_size - 72]
        assert self.payload_reads == ([len(self.cache_data) - frame.header_size] if expected_match else [])
        assert self.cabinet_events == (["create_decompressor", "decompress", "close_decompressor"]
                                       if expected_match and not short_read else [])
        recovered = self.get(FRAME + 0x240, "3Q")
        assert set(self.allocations) - before == ({recovered[0]} if recovered[0] else set())
        if accepted:
            self.put(OUTPUT, "3Q", *recovered)
            writer, code = self.load(expected, records, 1)
            checked = self.verify_fixups(writer, code, BASE, BASE + 0x50000)
            assert checked["accepted"]
            reader, = self.get(FRAME + 0x3D8, "Q")
            self.invoke(DESTROY, reader, 1)
            assert reader not in self.allocations
        else:
            checked = {}
        return dict(header_bytes=self.header_size, compare_passed=expected_match, reused=accepted,
                    payload_reads=len(self.payload_reads), cabinet_calls=len(self.cabinet_events), **checked)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    records, probe = FunctionRecordProbe(image), CacheReuseProbe(image)
    emitted = records.replay(0, *fixtures())["records"][:2]
    base, = records.get(records.writer + 0x60, "Q")
    source = bytes(records.machine.mem_read(base, len(emitted) * RECORD_SIZE))
    code = bytes((31 * i + 5) & 255 for i in range(0x160))
    probe.vectors = ImageVectors(code, {rva: i for i, (rva, _) in enumerate(emitted)}, ((7,), (), ()),
                                 ((fixup(1, 0x130, 0x10, 4),), (), ()), ())
    runs = []
    identities = {1: bytes(range(20)), 2: bytes(range(64))}
    for (kind, identity), name in product(identities.items(), (b"", b"fingerprint-tag", b"fingerprint-tag!")):
        same = (kind, identity, name)
        bad_primary = bytes((identity[0] ^ 1,)) + identity[1:]
        bad_tail = identity[:-1] + bytes((identity[-1] ^ 1,))
        different_kind = 3 - kind
        controls = [("match", same, 3, False, False), ("wrong_kind", (different_kind, identities[different_kind], name), 3, False, False),
                    ("identity_prefix", (kind, bad_primary, name), 3, False, False),
                    ("identity_tail", (kind, bad_tail, name), 3, False, False),
                    ("different_string_length", (kind, identity, name + b"+"), 3, False, False),
                    ("compression_low_word", same, 2, False, False),
                    ("compression_high_word", same, (1 << 32) + 3, False, False),
                    ("short_payload_read", same, 3, True, False), ("short_decompression", same, 3, False, True)]
        if name:
            controls.append(("different_string_bytes", (kind, identity, b"?" + name[1:]), 3, False, False))
        if kind == 2:
            controls.append(("identity_length", (kind, identity[:32], name), 3, False, False))
        for label, expected_fields, compression, short_read, short_decompression in controls:
            result = probe.reuse(source, emitted, kind, identity, name, *expected_fields, compression, short_read, short_decompression)
            runs.append(dict(case=label, identity_kind=kind, compared_string_length=len(name), compression=compression, **result))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=runs,
                comparison=dict(files=len(runs), matching_headers=sum(row["compare_passed"] for row in runs),
                                reused=sum(row["reused"] for row in runs), payload_reads=sum(row["payload_reads"] for row in runs)),
                fixtures=["native AGLF file bytes and controlled module identities and strings", "simulated file and Cabinet services",
                          "native deserializer, metadata verifier and image loader"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
