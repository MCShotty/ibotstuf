"""Discover Intel's native source function extents from synthetic PE exception records."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R15, UC_X86_REG_RBP, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP

from .audit_intel_native_decoded_module import compare as compare_decoded_module
from .audit_intel_optimized_static_execution import BASES, source_image
from .audit_intel_module_static_execution import SOURCE_OFFSETS, original_module
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_profiled_module_execution import TEXT_RVA
from .audit_intel_static_image_emission import NT, SECTION_TABLE
from .audit_intel_x86_native_decode import HEAP, STACK, NativeX86Decoder


ENTRY, DONE = 0x1814D1, 0x181658
PDATA_RVA, XDATA_RVA = 0x2000, 0x2100
FILE_ALIGNMENT = 0x200
RANGES = {
    "discover_functions_from_the_exception_table": (ENTRY, DONE),
    "construct_runtime_function_cursor": (0xF61D0, 0xF62DC),
    "advance_runtime_function_cursor": (0xF1C90, 0xF1D45),
    "decode_a_runtime_function_entry": (0xF22B0, 0xF2330),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(code[ENTRY], 1) == OPTIONS_GLOBAL
    for site, operand in ((0x181501, "0xf61d0"), (0x181533, "0xf1c90"), (0x181559, "0x181640"),
                          (0x181583, "0x16d7b0"), (0x1815D5, "0xf0010"), (0x181624, "0x141110"),
                          (0xF22C2, "eax, dword ptr [r8]"), (0xF22CB, "eax, dword ptr [r8 + 4]")):
        assert code[site].op_str == operand, hex(site)
    return ranges


def exception_image(original, rows, *, unwind_records=(), text_rva=TEXT_RVA, entry_offset=SOURCE_OFFSETS[1]):
    source, translated_rva, raw, overlay = source_image(original, 2, text_rva, FILE_ALIGNMENT, entry_offset=entry_offset)
    pdata_rva = 2 * text_rva
    header_offset = XDATA_RVA - PDATA_RVA
    assert len(rows) * 12 < header_offset
    data = bytearray(FILE_ALIGNMENT)
    for i, row in enumerate(rows):
        struct.pack_into("<3I", data, i * 12, *row)
    data[header_offset:header_offset + 4] = b"\x01\0\0\0"
    for rva, record in unwind_records:
        offset = rva - pdata_rva
        assert header_offset + 4 <= offset <= len(data) - len(record)
        data[offset:offset + len(record)] = record
    source[raw:raw] = data
    struct.pack_into("<2I", source, NT + 0xA0, pdata_rva, len(rows) * 12)
    struct.pack_into("<8s4I12xI", source, SECTION_TABLE + 40, b".pdata", len(data), pdata_rva, len(data), raw, 0x40000040)
    return source, translated_rva, raw + FILE_ALIGNMENT, overlay


class DiscoveryResult(NamedTuple):
    extents: tuple[tuple[int, int], ...]
    indexed_table_bytes: int


class FunctionDiscoveryProbe(NativeX86Decoder):
    def __init__(self, image):
        super().__init__(image)
        for base in BASES:
            self.vm.mem_map(base, 0x4000, UC_PROT_READ | UC_PROT_WRITE)

    def read_index(self, tree):
        head, count = self.get(tree, "2Q")
        root, = self.get(head + 8, "Q")
        result, pending = {}, [root]
        while pending:
            node = pending.pop()
            if node == head:
                continue
            assert len(result) < count
            left, _, right, start, end = self.get(node, "3Q8x2Q")
            assert start not in result
            result[start] = end
            pending.extend((left, right))
        assert len(result) == count
        return tuple(sorted(result.items()))

    def discover(self, source, loaded, enabled):
        pe = pefile.PE(data=bytes(source), fast_load=True)
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        self.vm.mem_write(loaded, bytes(0x4000))
        self.vm.mem_write(loaded, bytes(source[:pe.OPTIONAL_HEADER.SizeOfHeaders]))
        for section in pe.sections:
            address, content = loaded + section.VirtualAddress, bytes(section.get_data())
            for page in range(address & -0x1000, address + len(content), 0x1000):
                if not any(begin <= page <= end for begin, end, _ in self.vm.mem_regions()):
                    self.vm.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
            self.vm.mem_write(address, content)
        section = pe.sections[0]
        return self.discover_mapped(loaded, section, directory.VirtualAddress, directory.Size, enabled)

    def discover_mapped(self, loaded, section, table_rva, table_size, enabled, *, instruction_limit=500_000):
        start = loaded + section.VirtualAddress
        end = start + section.Misc_VirtualSize
        self.cursor, self.allocations = HEAP, set()
        stack, frame = STACK + 0x10000, STACK + 0xD000
        self.vm.mem_write(frame, bytes(0x1000))
        tracker, opts, flag = (self.reserve(length) for length in (0xA0, 0x288, 0x38))
        self.put(tracker + 0x88, "3Q", loaded, loaded + table_rva, table_size)
        self.put(frame + 0x1D8, "Q", tracker)
        self.put(self.base + OPTIONS_GLOBAL, "Q", opts)
        self.put(opts + 0x280, "Q", flag)
        self.put(flag + 0x30, "B", enabled)
        for field, size in ((0x150, 0x30), (0xB60, 0x28)):
            head = self.reserve(size)
            self.put(head, "3QH", head, head, head, 0x101)
            self.put(frame + field, "2Q", head, 0)
        for register, value in ((UC_X86_REG_RSP, stack), (UC_X86_REG_RBP, frame), (UC_X86_REG_R12, end),
                                (UC_X86_REG_R13, frame + 0x600), (UC_X86_REG_R15, start), (UC_X86_REG_RSI, frame + 0xC70)):
            self.vm.reg_write(register, value)
        self.vm.emu_start(self.base + ENTRY, self.base + DONE, count=instruction_limit)
        assert self.vm.reg_read(UC_X86_REG_RIP) == self.base + DONE
        extents = self.read_index(frame + 0x150)
        assert self.get(frame + 0xB68, "Q") == (len(extents),)
        indexed_bytes, = self.get(frame + 0x1E0, "Q")
        return DiscoveryResult(tuple((begin - loaded, end - loaded) for begin, end in extents), indexed_bytes)


def compare(image):
    probe = FunctionDiscoveryProbe(image)
    totals, witnesses = Counter(), []
    baseline, pairs = original_module(9, 7)
    records = tuple((TEXT_RVA + begin, TEXT_RVA + end, XDATA_RVA) for begin, end in pairs)
    for rows, base, enabled in product(((), records, ((0, 0, 0), *records[:1], (0, 0, 0), *records[1:]),
                                        ((0x100, 0x104, XDATA_RVA), *records, (0x3000, 0x3004, XDATA_RVA))),
                                       BASES, (False, True)):
        source, *_ = exception_image(baseline, rows)
        expected = tuple((lo, hi) for lo, hi, _ in rows if TEXT_RVA <= lo < hi <= TEXT_RVA + 0x590) if enabled else ()
        actual, indexed_bytes = probe.discover(source, base, enabled)
        assert actual == expected, (rows, base, enabled, actual)
        assert indexed_bytes == 12 * len(expected)
        totals.update(controls=1, declared_records=len(rows), discovered_extents=len(actual))
        if base == BASES[0]:
            witnesses.append(dict(records=rows, enabled=enabled, extents=actual))

    def prepare_source(code, extents):
        rows = tuple((TEXT_RVA + lo, TEXT_RVA + hi, XDATA_RVA) for lo, hi in extents)
        layout = exception_image(code, rows)
        first, first_bytes = probe.discover(layout[0], BASES[0], True)
        second, second_bytes = probe.discover(layout[0], BASES[1], True)
        assert first == second == tuple((lo, hi) for lo, hi, _ in rows)
        assert first_bytes == second_bytes == 12 * len(rows)
        totals.update(pipeline_extents=len(first), loaded_images=2)
        return layout, tuple((lo - TEXT_RVA, hi - TEXT_RVA) for lo, hi in first)

    pipeline = compare_decoded_module(image, prepare_source=prepare_source)
    return dict(discovery=dict(totals), witnesses=witnesses, pipeline=pipeline)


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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["function-boundary-reconciliation.json", "native-decoded-module.json"],
                  fixtures=["source PE exception directory and mapped sections supplied to native discovery",
                            "ordinary unchained unwind records", "discovered extents fed into native decoding and output"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
