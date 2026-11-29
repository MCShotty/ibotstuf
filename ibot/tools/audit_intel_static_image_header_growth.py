"""Verify Intel's section-table growth on synthetic, private PE buffers."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RBP

from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_static_image_emission import NT, SECTION_TABLE, StaticEmissionProbe, align, pe_fixture
from .audit_intel_x86_shortening import map_ranges


ADD_SECTION, COPY_SECTION = 0xD6210, 0xD87A0
SORT, SORTED, SORT_END = 0xD58E0, 0xD6CB9, 0xD620E
RANGES = {
    "sort_section_indices_by_descending_raw_end": (SORT, SORT_END),
    "move_the_original_sections_from_a_private_snapshot": (0xD6AD5, 0xD6E12),
    "move_trailing_bytes_before_zeroing_the_translated_slot": (0xD7231, 0xD7258),
    "finish_the_relocated_section_table": (0xD8145, 0xD855B),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, operands in (
        (0xD595E, "eax, dword ptr [rsi + rdx*8 + 0x14]"), (0xD5970, "0xd5990"),
        (0xD6CB4, "0xd58e0"), (0xD6CE3, "0x203ad0"), (0xD6D36, "dword ptr [r13 + rcx*8 + 0x14], eax"),
        (0xD7253, "0x203ad0"), (0xD8159, "dword ptr [rcx + 0x54], edx"),
        (0xD8236, "0x203a30"), (0xD84DB, "dword ptr [rax], r14d"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


def tight_fixture(count, file_alignment, raw_count, raw_width, overlay_bytes):
    section_alignment = 0x1000
    roomy, rva, _ = pe_fixture(count, section_alignment, file_alignment, b"")
    old_headers = align(SECTION_TABLE + count * 40, file_alignment)
    new_headers = align(SECTION_TABLE + (count + 1) * 40, file_alignment)
    assert old_headers < new_headers
    raw_end = old_headers + raw_count * raw_width
    data = roomy[:old_headers] + bytearray(raw_end - old_headers)
    struct.pack_into("<I", data, NT + 0x54, old_headers)
    extents = []
    for index in range(count):
        if index < raw_count:
            raw = old_headers + (raw_count - index - 1) * raw_width
            width = raw_width
            data[raw:raw + width] = bytes((19 * i + 3 * index + 11) & 255 for i in range(width))
        else:
            raw = width = 0
        struct.pack_into("<2I12xI", data, SECTION_TABLE + 40 * index + 0x10,
                         width, raw, 0x40000040 if width else 0xC0000080)
        extents.append((raw, width))
    data.extend(bytes((41 * i + 53) & 255 for i in range(overlay_bytes)))
    return data, extents, raw_end, rva


class HeaderGrowthProbe(StaticEmissionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, ((SORT, SORT_END),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.read_sorted, begin=SORTED, end=SORTED)

    def read_sorted(self, vm, address, size, data):
        frame = vm.reg_read(UC_X86_REG_RBP)
        count, = self.get(frame + 0x58, "H")
        vector, = self.get(frame + 0x60, "Q")
        assert self.sort_order is None
        self.sort_order = self.get(vector, f"{count}H")

    def write(self, data, extents, raw_end, rva, file_alignment, payload):
        self.cursor, self.allocations, self.sort_order = HEAP, {}, None
        old, cells, writer, name, out, vector, body = (
            self.reserve(n) for n in (len(data), 24, 0x30, 32, 4, 16, len(payload))
        )
        self.machine.mem_write(old, bytes(data))
        self.machine.mem_write(body, payload)
        self.put(cells, "QI4xQ", old, len(data), old + NT)
        self.put(writer, "4Q", cells, cells + 8, cells + 16, old)
        self.put(name, "16s2Q", self.name, len(self.name), 15)
        self.put(out, "I", 0xDEADBEEF)
        self.put(vector, "2Q", body, body + len(payload))
        assert self.invoke(ADD_SECTION, writer, name, len(payload), out) & 0xFF == 1

        shift = align(raw_end - min(offset for offset, _ in extents), file_alignment)
        position = raw_end + shift
        capacity = align(len(payload), file_alignment)
        length = align(len(data), file_alignment) + shift + capacity
        headers = align(SECTION_TABLE + 40 * (len(extents) + 1), file_alignment)
        image, native_length, header = self.get(cells, "QI4xQ")
        assert header == image + NT and native_length == length
        assert old not in self.allocations and self.allocations[image] == length
        assert self.get(out, "I") == (rva,)
        assert self.get(writer + 0x18, "Q4I") == (image, 0, position, rva, capacity)
        assert sorted(self.sort_order) == list(range(len(extents)))
        sorted_ends = [sum(extents[i]) for i in self.sort_order]
        assert sorted_ends == sorted(sorted_ends, reverse=True)

        expected = bytearray(data) + bytearray(length - len(data))
        for i, (offset, width) in enumerate(extents):
            struct.pack_into("<I", expected, SECTION_TABLE + 40 * i + 0x14, offset + shift)
            expected[offset + shift:offset + shift + width] = data[offset:offset + width]
        overlay = data[raw_end:]
        expected[position:position + len(overlay)] = overlay
        expected[position:position + capacity] = bytes(capacity)
        struct.pack_into("<H", expected, NT + 6, len(extents) + 1)
        struct.pack_into("<2I", expected, NT + 0x50, rva + align(len(payload), 0x1000), headers)
        struct.pack_into("<8s4I12xI", expected, SECTION_TABLE + 40 * len(extents), self.name, len(payload), rva,
                         capacity, position, 0x60000020)
        assert bytes(self.machine.mem_read(image, length)) == expected
        reserved_hash = hashlib.sha256(expected).hexdigest()

        self.invoke(COPY_SECTION, writer, vector)
        expected[position:position + len(payload)] = payload
        actual = bytes(self.machine.mem_read(image, length))
        assert actual == expected and self.get(writer + 0x20, "I") == (len(payload),)
        moved_suffix = actual[position + capacity:position + len(overlay)]
        assert moved_suffix == overlay[capacity:]
        return dict(source_raw_end=raw_end, sorted_section_indices=self.sort_order, raw_shift=shift, new_header_size=headers,
                    section_rva=rva, section_raw_offset=position, section_raw_size=capacity, image_size=length,
                    moved_overlay_bytes=len(overlay), cleared_moved_overlay_bytes=min(capacity, len(overlay)),
                    reserved_sha256=reserved_hash, emitted_sha256=hashlib.sha256(actual).hexdigest())


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = HeaderGrowthProbe(image)
    shapes = ((3, 0x200, 1, 0x200), (3, 0x200, 3, 0x200), (15, 0x400, 2, 0x400),
              (28, 0x200, 5, 0x400), (41, 0x200, 8, 0x200))
    cases = []
    for (count, alignment, raw_count, width), overlay, length in product(shapes, (0, 73, 0x603), (0x180, 0x481)):
        source, rows, raw_end, rva = tight_fixture(count, alignment, raw_count, width, overlay)
        payload = bytes((31 * offset + 3) & 255 for offset in range(length))
        result = probe.write(source, rows, raw_end, rva, alignment, payload)
        cases.append(dict(sections=count, file_alignment=alignment, raw_sections=raw_count, raw_width=width,
                          overlay_size=overlay, payload_size=length, **result))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=cases,
                comparison=dict(images=len(cases), source_sections=sum(row["sections"] for row in cases),
                                sorted_large_section_tables=sum(row["sections"] > 32 for row in cases)),
                fixtures=["synthetic PE images with no space for a new section header",
                          "private buffers and simulated allocation and copy services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
