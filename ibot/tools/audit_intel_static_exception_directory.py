"""Verify the exception directory Intel emits after static translation."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RSP

from .audit_intel_function_data_emission import WRITER
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_static_image_emission import EMITTED, NT, SECTION_TABLE, StaticEmissionProbe, align, image_code, pe_fixture
from .audit_intel_static_image_header_growth import SORT as SORT_SECTIONS, SORT_END as SORT_SECTIONS_END
from .audit_intel_thunk_function_records import RECORD_SIZE, VTABLE
from .audit_intel_x86_shortening import map_ranges


BUILD, DONE, COLLECT, SORT = 0xC372E, 0xC3E23, 0xE1900, 0xC9850
IMAGE_STATE, SECTION_NAME = 0x2250470, 0x1ED639F
RANGES = {
    "locate_the_original_exception_table": (EMITTED, 0xC37F2),
    "merge_sort_and_emit_the_new_exception_directory": (0xC39A5, DONE),
    "append_first_runtime_function_for_each_nonempty_range": (COLLECT, 0xE1AF9),
    "sort_runtime_functions_by_start": (SORT, 0xCA1F2),
    "copy_exception_section_name": (0x35FB0, 0x3608B),
    "measure_section_name": (0x172D390, 0x172D438),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert rip_target(code[EMITTED], 1) == OPTIONS_GLOBAL
    assert rip_target(code[0xC3765], 1) == IMAGE_STATE
    assert rip_target(code[0xC3C46], 1) == SECTION_NAME
    assert image.get_string_at_rva(SECTION_NAME) == b".pdata"
    for site, operands in (
        (0xC3753, "rax, qword ptr [rax + 0x358]"), (0xC3AE9, "r9d, 4"), (0xC3AFE, "r9d, 5"),
        (0xC3AEF, "0xe1900"), (0xC3B04, "0xe1900"), (0xC3B3C, "0xc9850"),
        (0xC3C79, "0xd6210"), (0xC3D64, "0xd87a0"), (0xC3D82, "dword ptr [rax + 0xa0], ecx"),
        (0xC3D88, "dword ptr [rax + 0xa4], ebx"), (0xC3D96, "dword ptr [rdx + rax*8 + 0x14], 0x40000040"),
        (0xE1936, "rcx, 0xc"), (0xE1948, "rcx, qword ptr [rdx + rax]"), (0xC98D3, "r13d, dword ptr [rbx]"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


def translation_payload(rva, count):
    code = image_code(0x1000)
    code[0xE00:0xE04] = b"\x01\0\0\0"
    ranges, appended = [], []
    for i in range(count):
        extents = []
        for selector, delta in enumerate((0, 32)):
            offset = 0x100 + 64 * i + delta
            reverse_rank = 2 * (count - i - 1) + selector
            rank = reverse_rank % 3 if count < 5 else reverse_rank
            start = rva + 0xD00 + 4 * rank
            row = (start, start + (i % 3) + 1, rva + 0xE00)
            alternate = (start + 1, start + 2, rva + 0xE00)
            struct.pack_into("<6I", code, offset, *row, *alternate)
            width = (0, 11, 12, 24, -3)[(i + 2 * selector) % 5]
            extents += [offset, offset + width]
            if width >= 12:
                appended.append(row)
        ranges.append(tuple(extents))
    return code, ranges, appended


def exception_fixture(source_count, file_alignment, section_alignment):
    source, rva, raw = pe_fixture(2, section_alignment, file_alignment, b"")
    original = [(start, start + 3, 0x1380) for start in (
        0x1100 + 4 * (source_count - i - 1) for i in range(source_count)
    )]
    tail = b"tail!" if original else b""
    if original:
        stored = b"".join(struct.pack("<3I", *row) for row in original) + tail
        struct.pack_into("<2I", source, NT + 0xA0, 0x1020, len(stored))
        start = raw - file_alignment + 0x20
        source[start:start + len(stored)] = stored
        source[raw - file_alignment + 0x380:raw - file_alignment + 0x384] = b"\x01\0\0\0"
    return source, rva, raw, original, tail


class StaticExceptionDirectoryProbe(StaticEmissionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (DONE, DONE + 1), (SORT_SECTIONS, SORT_SECTIONS_END)), UC_PROT_READ | UC_PROT_EXEC,
                   reuse_pages=True)
        map_ranges(self.machine, image, ((SECTION_NAME, SECTION_NAME + 16),), UC_PROT_READ, reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.record_sort, begin=SORT, end=SORT)

    def get_current_image(self, state):
        address, length, header = self.get(state, "QI12xQ")
        assert header == address + NT
        return address, bytes(self.machine.mem_read(address, length))

    def record_sort(self, vm, address, size, data):
        if self.get(vm.reg_read(UC_X86_REG_RSP), "Q") != (0xC3B41,):
            return
        assert self.sort_input is None
        begin, end = (vm.reg_read(register) for register in (UC_X86_REG_RCX, UC_X86_REG_RDX))
        assert (end - begin) % 12 == 0
        self.sort_input = [self.get(position, "3I") for position in range(begin, end, 12)]

    def write_directory(self, source_count, translated_count, active):
        file_alignment, section_alignment = 0x400, 0x1000
        source, rva, raw, original, tail = exception_fixture(source_count, file_alignment, section_alignment)
        code, bounds, translated = translation_payload(rva, translated_count)
        self.write_image(source, code, rva, raw, file_alignment, section_alignment, active)
        return self.collect_directory(original, tail, translated, bounds, active=active, rva=rva,
                                      payload_size=len(code), file_alignment=file_alignment, section_alignment=section_alignment)

    def collect_directory(self, original, tail, translated, bounds, *, active, rva, payload_size, file_alignment, section_alignment):
        cells, = self.get(FRAME - 0x10, "Q")
        image, length, header = self.get(cells, "QI4xQ")
        previous = bytes(self.machine.mem_read(image, length))
        state, diag = self.reserve(0x40), self.reserve(0x38)
        self.put(state, "QI12xQ", image, length, header)
        self.put(IMAGE_STATE, "Q", state)
        settings, = self.get(OPTIONS_GLOBAL, "Q")
        self.put(settings + 0x350, "Q", diag)
        records = self.reserve(RECORD_SIZE * len(bounds)) if bounds else 0
        for i, extents in enumerate(bounds):
            record = records + i * RECORD_SIZE
            self.put(record, "Q", VTABLE)
            self.put(record + 0x58, "4I", *extents)
        self.put(WRITER + 0x60, "2Q", records, records + RECORD_SIZE * len(bounds))
        self.sort_input = None

        self.run_span(BUILD, DONE, ((UC_X86_REG_RAX, settings), (UC_X86_REG_RDI, WRITER + 0x20)))
        _, output = self.get_current_image(state)
        expected = bytearray(previous)
        rows = original + translated if active else []
        assert self.sort_input == (rows if active else None)
        directory_rva, directory_size = 0, 0
        if rows:
            previous_pe = pefile.PE(data=previous, fast_load=True)
            if original:
                old_directory = previous_pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
                old_section = previous_pe.get_section_by_rva(old_directory.VirtualAddress)
                name_offset = old_section.get_file_offset()
                expected[name_offset:name_offset + 8] = b".pdata0\0"
            count, = struct.unpack_from("<H", expected, NT + 6)
            directory_rva = rva + align(payload_size, section_alignment)
            directory_size = len(rows) * 12
            capacity = align(directory_size, file_alignment)
            final_extent = directory_rva + align(directory_size, section_alignment)
            extents = [(s.PointerToRawData, s.SizeOfRawData) for s in previous_pe.sections]
            raw_end = max(start + size for start, size in extents)
            headers = align(SECTION_TABLE + (count + 1) * 40, file_alignment)
            raw = raw_end
            if headers > previous_pe.OPTIONAL_HEADER.SizeOfHeaders:
                shift = align(raw_end - min(start for start, _ in extents), file_alignment)
                raw += shift
                expected.extend(bytes(align(length, file_alignment) + shift + capacity - length))
                for i, (start, size) in enumerate(extents):
                    struct.pack_into("<I", expected, SECTION_TABLE + i * 40 + 0x14, start + shift)
                    expected[start + shift:start + shift + size] = previous[start:start + size]
                overlay = previous[raw_end:]
                expected[raw:raw + len(overlay)] = overlay
                expected[raw:raw + capacity] = bytes(capacity)
                struct.pack_into("<I", expected, NT + 0x54, headers)
            else:
                expected[raw:raw] = bytes(capacity)
                expected.extend(bytes(align(len(expected), file_alignment) - len(expected)))
            raw_bytes = output[raw:raw + directory_size]
            actual_rows = list(struct.iter_unpack("<3I", raw_bytes))
            assert sorted(actual_rows) == sorted(rows)
            assert [row[0] for row in actual_rows] == sorted(row[0] for row in rows)
            if len(rows) <= 32:
                assert actual_rows == sorted(rows, key=lambda row: row[0])
            expected[raw:raw + directory_size] = raw_bytes
            struct.pack_into("<H", expected, NT + 6, count + 1)
            struct.pack_into("<I", expected, NT + 0x50, final_extent)
            struct.pack_into("<2I", expected, NT + 0xA0, directory_rva, directory_size)
            struct.pack_into("<8s4I12xI", expected, SECTION_TABLE + count * 40, b".pdata", directory_size,
                             directory_rva, capacity, raw, 0x40000040)
        assert output == expected
        assert (image in self.allocations) == (not rows)
        return dict(enabled=active, existing_rows=len(original), existing_trailing_bytes=len(tail),
                    function_records=len(bounds), translated_rows=len(translated) if active else 0,
                    emitted_directory_rva=directory_rva, emitted_directory_bytes=directory_size, emitted_rows=len(rows),
                    file_sha256=hashlib.sha256(output).hexdigest())


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = StaticExceptionDirectoryProbe(image)
    cases = [probe.write_directory(source, translated, active)
             for source, translated, active in product((0, 3, 36), (0, 4, 37), (False, True))]
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=cases,
                comparison=dict(images=len(cases), new_directories=sum(bool(row["emitted_rows"]) for row in cases),
                                runtime_function_rows=sum(row["emitted_rows"] for row in cases)),
                fixtures=["native static code-section output in private PE buffers", "synthetic original and translated runtime-function rows",
                          "simulated runtime memory services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
