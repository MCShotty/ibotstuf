"""Replay Intel's static translation section placement in private PE buffers."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RSI, UC_X86_REG_RDI

from ..reference.translation_metadata import apply_runtime_relocations, rebase_static_exception_words
from .audit_intel_function_data_emission import WRITER
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_runtime_relocations import fixup
from .audit_intel_static_exception_words import StaticExceptionProbe
from .audit_intel_thunk_function_records import RECORD_SIZE, VTABLE
from .audit_intel_x86_shortening import map_ranges


SIZE_CHECK, SIZE_ACCEPTED, SIZE_REJECTED = 0xC33C6, 0xC35C9, 0xC6A61
EMIT, EMITTED, SECTION_REJECTED, FIXUPS_REJECTED = 0xC3687, 0xC3727, 0xC6BD8, 0xC3E45
ALLOCATE_IMAGE = 0x3BA340
NT, SECTION_TABLE = 0x80, 0x188
RANGES = {
    "bound_total_function_bytes_and_the_translation_buffer": (SIZE_CHECK, SIZE_ACCEPTED),
    "apply_static_fixups_and_append_translated_bytes": (EMIT, EMITTED),
    "allocate_and_describe_the_new_pe_section": (0xD6210, 0xD855B),
    "copy_bytes_to_the_reserved_section": (0xD87A0, 0xD88E9),
}
STOPS = (SIZE_ACCEPTED, SIZE_REJECTED, EMITTED, SECTION_REJECTED, FIXUPS_REJECTED)
JUMP_TABLES = (0x1ECE04C, 0x1ECE1D4)
RUNTIME_FUNCTION = (0x50, 0x5C)
EXCEPTION_WORDS = (0x50, 0x54, 0x58, 0x74, 0x78)
EXCEPTION_RANGES = ((*RUNTIME_FUNCTION, 0, 0),)


def align(value, alignment):
    return (value + alignment - 1) & -alignment


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert rip_target(code[0xC34CA], 1) == JUMP_TABLES[0]
    for site, operands in (
        (0xC35A8, "ecx, 0x80000000"), (0xC35B0, "0xc6a61"), (0xC35C3, "0xc6a61"),
        (0xC369E, "0xd6210"), (0xC36ED, "0xc6bd8"), (0xC370A, "0xe1ba0"), (0xC3722, "0xd87a0"),
        (0xD6283, "r15d, dword ptr [rcx + 0x3c]"), (0xD629F, "edx, dword ptr [rcx + 0x38]"),
        (0xD66EC, "word ptr [rbp + 0x58], 0x5f"), (0xD770B, "0x3ba340"),
        (0xD7807, "rax, 0x6000002000000000"), (0xD7D9B, "dword ptr [rax + 0x50], ecx"),
        (0xD88C5, "rax, qword ptr [rsi]"), (0xD88CB, "0x203ad0"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


def pe_fixture(count, section_alignment, file_alignment, overlay):
    first_raw = align(SECTION_TABLE + 40 * (count + 1), file_alignment)
    raw_end = first_raw + file_alignment
    data = bytearray(raw_end) + overlay
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, NT)
    struct.pack_into("<4s2H12x2H", data, NT, b"PE\0\0", 0x8664, count, 0xF0, 0x22)
    struct.pack_into("<H", data, NT + 0x18, 0x20B)
    struct.pack_into("<2I", data, NT + 0x38, section_alignment, file_alignment)
    struct.pack_into("<I", data, NT + 0x54, first_raw)
    struct.pack_into("<I", data, NT + 0x84, 16)
    virtual_end = 0
    for i in range(count):
        address = (i + 1) * section_alignment
        size = 0x590 + (i % 3) * 0x100
        end = address + align(size, section_alignment)
        virtual_end = max(virtual_end, end)
        raw_size, raw = (file_alignment, first_raw) if i == 0 else (0, 0)
        struct.pack_into("<8s4I12xI", data, SECTION_TABLE + 40 * i, f".s{i}".encode(), size, address,
                         raw_size, raw, 0x40000040 if raw else 0xC0000080)
    data[first_raw:raw_end] = bytes((19 * i + 11) & 255 for i in range(file_alignment))
    struct.pack_into("<I", data, NT + 0x50, virtual_end)
    return data, virtual_end, raw_end


def image_code(length):
    code = bytearray((23 * i + 7) & 255 for i in range(length))
    struct.pack_into("<3I", code, RUNTIME_FUNCTION[0], 0x80, 0x90, 0x70)
    code[0x70:0x74] = bytes((0x09, 0, 0, 0))
    struct.pack_into("<2I", code, 0x74, 0x80, 0x90)
    return code


class StaticEmissionProbe(StaticExceptionProbe):
    def __init__(self, image, *, stops=STOPS):
        super().__init__(image)
        boundaries = tuple((address, address + 1) for address in STOPS)
        map_ranges(self.machine, image, (*RANGES.values(), *boundaries), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (JUMP_TABLES,), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_write(ALLOCATE_IMAGE, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.allocate, begin=ALLOCATE_IMAGE, end=ALLOCATE_IMAGE)
        for stop in stops:
            self.machine.hook_add(UC_HOOK_CODE, lambda vm, *_: vm.emu_stop(), begin=stop, end=stop)
        self.name = image.get_string_at_rva(0x1ED631C)
        assert self.name == b".static"

    def size_check(self, extents, output_size):
        self.cursor, self.allocations = HEAP, {}
        self.put(FRAME + 0x1290, "Q", WRITER)
        self.put(WRITER + 0x20, "2Q", HEAP, HEAP + output_size)
        rows = self.reserve(len(extents) * RECORD_SIZE) if extents else 0
        self.put(WRITER + 0x60, "2Q", rows, rows + len(extents) * RECORD_SIZE)
        for i, (start, end) in enumerate(extents):
            self.put(rows + i * RECORD_SIZE + 0x38, "2I", start, end)
        total = sum((end - start) & 0xFFFFFFFF for start, end in extents)
        accepted = total <= 0x80000000 and output_size <= 0x80000000
        self.run_span(SIZE_CHECK, SIZE_ACCEPTED if accepted else SIZE_REJECTED)
        return dict(extents=extents, function_bytes=total, output_bytes=output_size, accepted=accepted)

    def write_image(self, data, code, expected_rva, expected_raw, file_alignment, section_alignment, exception, *,
                    invalid_layout=False, section_rejected=False, fixups=None,
                    exception_words=EXCEPTION_WORDS, exception_ranges=EXCEPTION_RANGES):
        self.cursor, self.allocations = HEAP, {}
        self.checks, self.outside = [], []
        self.machine.mem_write(WRITER, bytes(0x1A0))
        self.machine.mem_write(FRAME - 0x10, bytes(0x40))
        old, cells, payload = (self.reserve(length) for length in (len(data), 24, max(len(code), 1)))
        rows = self.reserve(RECORD_SIZE * len(exception_ranges)) if exception_ranges else 0
        original_count, = struct.unpack_from("<H", data, NT + 6)
        self.machine.mem_write(old, bytes(data))
        if code:
            self.machine.mem_write(payload, bytes(code))
        self.put(cells, "QI4xQ", old, len(data), old + NT)
        self.put(FRAME - 0x10, "4Q", cells, cells + 8, cells + 16, old)
        self.put(FRAME + 0x1040, "16s2Q", self.name, len(self.name), 15)
        self.put(FRAME + 0x1230, "I", 0xDEADBEEF)
        self.put(FRAME + 0x1290, "Q", WRITER)
        self.put(WRITER + 0x20, "2Q", payload, payload + len(code))
        if fixups is None:
            layout = (fixup(1, 0xA8, 0x20, 4),)
            trampoline = (fixup(0, 0x1018, 0xA8),)
        else:
            layout, trampoline = fixups
        if invalid_layout:
            layout += (fixup(2, 0xB0, 0x28),)
        self.seed_relocations(0xF0, layout)
        self.seed_relocations(0xD8, trampoline)
        words = self.reserve(4 * len(exception_words)) if exception_words else 0
        if exception_words:
            self.put(words, f"{len(exception_words)}I", *exception_words)
        self.put(WRITER + 0x38, "2Q", words, words + 4 * len(exception_words))
        for index, bounds in enumerate(exception_ranges):
            record = rows + index * RECORD_SIZE
            self.put(record, "Q", VTABLE)
            self.put(record + 0x58, "4I", *bounds)
        self.put(WRITER + 0x60, "2Q", rows, rows + RECORD_SIZE * len(exception_ranges))
        settings, exception_option, static_option = (self.reserve(n) for n in (0x368, 0x38, 0x38))
        self.put(OPTIONS_GLOBAL, "Q", settings)
        self.put(settings + 0x358, "2Q", exception_option, static_option)
        self.put(exception_option + 0x30, "I", int(exception))
        self.put(static_option + 0x30, "B", 1)

        if section_rejected:
            stop = SECTION_REJECTED
        else:
            relocated = bytearray(code)
            ranges = (bounds[part:part + 2] for bounds in exception_ranges for part in (0, 2))
            checks = rebase_static_exception_words(relocated, exception_words, ranges, expected_rva) if exception else ()
            accepted = apply_runtime_relocations(relocated, layout, trampoline, 0, expected_rva, static=True)
            assert not invalid_layout or not accepted
            stop = EMITTED if accepted else FIXUPS_REJECTED
        self.run_span(EMIT, stop, ((UC_X86_REG_RSI, payload), (UC_X86_REG_RDI, payload + len(code))))
        actual_address, actual_length, actual_nt = self.get(cells, "QI4xQ")
        actual = bytes(self.machine.mem_read(actual_address, actual_length))
        assert actual_nt == actual_address + NT
        if section_rejected:
            assert actual_address == old and actual == data and self.get(FRAME + 0x1230, "I") == (0xDEADBEEF,)
            return dict(status="section_rejected", file_sha256=hashlib.sha256(actual).hexdigest())

        assert bytes(self.machine.mem_read(payload, len(code))) == relocated
        assert self.checks == [(expected_rva + len(code), rva) for rva in checks] and not self.outside
        assert self.get(FRAME + 0x1230, "I") == (expected_rva,)

        raw_size = align(len(code), file_alignment)
        overlay = bytes(data[expected_raw:])
        output = bytearray(data[:expected_raw]) + bytearray(raw_size) + overlay
        output.extend(bytes(align(len(output), file_alignment) - len(output)))
        struct.pack_into("<H", output, NT + 6, original_count + 1)
        struct.pack_into("<I", output, NT + 0x50, expected_rva + align(len(code), section_alignment))
        struct.pack_into("<8s4I12xI", output, SECTION_TABLE + original_count * 40, self.name, len(code), expected_rva,
                         raw_size, expected_raw, 0x60000020)
        if accepted:
            output[expected_raw:expected_raw + len(code)] = relocated
        assert actual == output
        assert old not in self.allocations and self.allocations[actual_address] == len(output)
        assert self.get(FRAME + 0x10, "4I") == (len(code) if accepted else 0, expected_raw, expected_rva, raw_size)
        return dict(status="appended" if accepted else "fixups_rejected", section_rva=expected_rva, section_raw=expected_raw,
                    section_raw_size=raw_size, image_bytes=len(output), preserved_overlay_bytes=len(overlay),
                    exception_checks=len(checks), file_sha256=hashlib.sha256(actual).hexdigest())


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = StaticEmissionProbe(image)
    extents = ((), ((0, 0x80000000),), ((0, 0x80000001),), ((0xFFFFFFFF, 0),), ((1, 0),),
               ((0, 0x10000000),) * 8, ((0, 0x10000000),) * 8 + ((40, 41),))
    sizes = [probe.size_check(rows, span) for rows, span in product(extents, (0, 0x80000000, 0x80000001))]
    images = []
    for count, file_alignment, length, exception in product((1, 7, 8, 95), (0x200, 0x400), (0x180, 0x481), (False, True)):
        section_alignment = 0x1000 if file_alignment == 0x200 else 0x2000
        overlay = b"retained-overlay" if count in (7, 95) else b""
        source, rva, raw = pe_fixture(count, section_alignment, file_alignment, overlay)
        result = probe.write_image(source, image_code(length), rva, raw, file_alignment, section_alignment, exception)
        images.append(dict(sections=count, file_alignment=file_alignment, section_alignment=section_alignment,
                           payload_bytes=length, exception=exception, **result))
    for count, length, invalid_layout in ((96, 0x180, False), (1, 0, False), (1, 0x180, True)):
        source, rva, raw = pe_fixture(count, 0x1000, 0x200, b"")
        code = image_code(length) if length else b""
        result = probe.write_image(source, code, rva, raw, 0x200, 0x1000, True, invalid_layout=invalid_layout,
                                   section_rejected=count == 96 or not length)
        images.append(dict(sections=count, file_alignment=0x200, section_alignment=0x1000, payload_bytes=length,
                           exception=True, **result))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, size_cases=sizes, image_cases=images,
                comparison=dict(size_checks=len(sizes), size_checks_accepted=sum(row["accepted"] for row in sizes),
                                image_replays=len(images), emitted=sum(row["status"] == "appended" for row in images)),
                fixtures=["private PE32+ buffers with section-table room", "synthetic translated bytes and fixup vectors",
                          "simulated allocators, zeroing and copies"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
