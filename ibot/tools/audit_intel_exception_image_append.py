"""Replay the native image writer on bytes emitted by the Windows metadata writers."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_basic_unwind_metadata import BasicUnwindProbe
from .audit_intel_exception_writer_registry import FRAME, WORK
from .audit_intel_fh3_image_metadata import UNWIND
from .audit_intel_fh3_split_metadata import FH3SplitProbe
from .audit_intel_fh4_header import SP
from .audit_intel_fh4_image_metadata import BLOCK_OFFSETS
from .audit_intel_fh4_lift import HEAP, HEAP_SIZE, FH4LiftProbe
from .audit_intel_fh4_split_metadata import FH4SplitProbe
from .audit_intel_function_data_emission import CPU_LEVEL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_seh_image_metadata import OFFSETS, SCOPES, SEHImageProbe
from .audit_intel_x86_shortening import map_ranges


APPEND_RECORD, NEXT_RECORD, APPEND_BYTES = 0x15A6EF, 0x15A330, 0xD9C30
RANGES = {
    "append_cold_then_hot_records_and_release_vectors": (APPEND_RECORD, 0x15A81C),
    "release_hot_vector_and_advance_record_origin": (0x15A316, NEXT_RECORD),
    "append_aligned_bytes_to_image_writer": (APPEND_BYTES, 0xDA0E0),
}
OUTPUT, CONTEXT, ROW, SOURCE, SHARED = (WORK + offset for offset in (0, 0x200, 0x700, 0x800, 0x900))
ORIGIN = FRAME + 0x3C0


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(code[0xD9DC4], 1) == CPU_LEVEL
    for site, operands in (
        (0x15A722, hex(APPEND_BYTES)), (0x15A75A, hex(APPEND_BYTES)),
        (0x15A732, "dword ptr [rbx + 0x60], eax"), (0x15A735, "dword ptr [rbx + 0x64], esi"),
        (0x15A762, "dword ptr [rbx + 0x58], esi"), (0x15A765, "dword ptr [rbx + 0x5c], edi"),
        (0x15A76F, "dword ptr [rbx + 0x34], eax"), (0x15A323, "qword ptr [rbp + 0x3c0], rsi"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class ExceptionImageAppendProbe(FH4LiftProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((CPU_LEVEL, CPU_LEVEL + 4),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(WORK, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.hook_add(UC_HOOK_CODE, self.record_append, begin=APPEND_BYTES, end=APPEND_BYTES)
        self.cpu_level = read_rva(image, CPU_LEVEL, 4)

    def stage_vector(self, address, contents, capacity):
        assert len(contents) <= capacity
        start = 0
        if capacity:
            allocation = self.cursor
            size = capacity + (0x27 if capacity >= 0x1000 else 0)
            self.cursor = (allocation + size + 15) & -16
            assert self.cursor <= HEAP + HEAP_SIZE
            self.allocations[allocation] = size
            start = allocation
            if capacity >= 0x1000:
                start = (allocation + 0x27) & -32
                self.put(start - 8, "Q", allocation)
            self.machine.mem_write(start, contents.ljust(capacity, b"\xa5"))
        self.put(address, "3Q", start, start + len(contents), start + capacity)
        return start

    def record_append(self, vm, _address, _size, _data):
        self.calls.append(tuple(vm.reg_read(reg) for reg in (
            x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_R9,
        )))

    def seed(self, image_origin, prefix, capacity):
        self.cursor, self.allocations, self.released = HEAP, {}, 0
        self.machine.mem_write(CPU_LEVEL, self.cpu_level)
        self.stage_vector(OUTPUT + 0x20, prefix, capacity)
        self.put(CONTEXT + 0x20, "Q", OUTPUT)
        self.put(FRAME + 0x3E0, "Q", CONTEXT)
        self.put(ORIGIN, "Q", image_origin + len(prefix))
        self.put(SHARED, "Q", SOURCE)
        self.contents = prefix

    def append(self, tag, hot, cold, origin, large_temporary):
        assert self.read(ORIGIN, "Q") == (origin,)
        first, end, capacity = self.read(OUTPUT + 0x20, "3Q")
        assert end - first == len(self.contents)
        expected_capacity = capacity - first
        grew = 0
        used = len(self.contents)
        for part in (cold, hot):
            used += len(part)
            if used > expected_capacity:
                expected_capacity = max(used, expected_capacity + expected_capacity // 2)
                grew += 1

        hot_pointer = self.stage_vector(FRAME + 0x2A0, hot, 0x1028 if large_temporary else len(hot) + 8)
        cold_pointer = self.stage_vector(FRAME + 0x230, cold, len(cold) + 8 if cold else 0)
        self.put(SOURCE + 8, "I", tag)
        expected_row = bytearray(b"\x7d" * 0x68)
        self.machine.mem_write(ROW, bytes(expected_row))
        released = self.released
        self.calls = []
        for reg, value in ((x86.UC_X86_REG_RSP, SP - 8), (x86.UC_X86_REG_RBP, FRAME),
                           (x86.UC_X86_REG_RBX, ROW), (x86.UC_X86_REG_R12, SHARED)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(APPEND_RECORD, NEXT_RECORD, count=9000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == NEXT_RECORD
        assert self.calls == [(OUTPUT, cold_pointer, len(cold), 1), (OUTPUT, hot_pointer, len(hot), 1)]

        hot_start, next_origin = origin + len(cold), origin + len(cold) + len(hot)
        struct.pack_into("<I", expected_row, 0x34, tag)
        struct.pack_into("<4I", expected_row, 0x58, hot_start, next_origin, origin, hot_start)
        assert self.machine.mem_read(ROW, len(expected_row)) == expected_row
        assert self.read(ORIGIN, "Q") == (next_origin,)
        start, end, limit = self.read(OUTPUT + 0x20, "3Q")
        assert (end - start, limit - start) == (used, expected_capacity)
        self.contents += cold + hot
        assert self.machine.mem_read(start, used) == self.contents
        owned = set()
        self.vector(OUTPUT + 0x20, 1, owned)
        assert set(self.allocations) == owned
        released_outputs = grew - int(not first and grew > 0)
        assert self.released - released == released_outputs + 1 + bool(cold)
        return next_origin, grew, (hot_start, next_origin, origin, hot_start)


def metadata(probes, tag, split, mode, slots, origin, *, code_offset):
    basic, seh, fh3, fh4 = probes
    base = 0x180010000
    if tag in (0, 4):
        hot, cold, references = basic.emit(gs=tag == 4, registered=mode, split=split, mode=mode, slots=slots,
                                           placement=(base, code_offset + 0x201, origin))
    elif tag in (1, 5):
        hot, cold, references, *_ = seh.emit_scopes(SCOPES, OFFSETS, gs=tag == 5, mode=mode, slots=slots, split=split,
                                                    placement=(base, code_offset + 0x500, origin))
    elif tag in (2, 6):
        hot, cold, references, *_ = fh3.emit_fh3(gs=tag == 6, mode=mode, slots=slots, actions=UNWIND, typed=True,
                                                 reordered=split, storage=(base, code_offset + 0x410, origin),
                                                 cold_part=(code_offset + 0x80, 2) if split else None)
    else:
        hot, cold, references, *_ = fh4.emit_metadata(gs=tag == 7, mode=mode, slots=slots, active_unwind=True, active_ip=True,
                                                      order=BLOCK_OFFSETS, storage=(base, code_offset + 0x201, origin, 0x6B0),
                                                      cold_part=(code_offset + 0x18C0, 4) if split else None)
    return bytes.fromhex(hot), bytes.fromhex(cold), references


def compare(image):
    probes = (BasicUnwindProbe(image), SEHImageProbe(image), FH3SplitProbe(image), FH4SplitProbe(image))
    appender = ExceptionImageAppendProbe(image)
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    cases = product((False, True), (False, True), (0, 3), ((0, 0), (16, 24), (32, 0x800), (0xFF0, 0x1000)))
    for reverse, mode, slots, (prefix_size, capacity) in cases:
        image_origin = 0x1940
        prefix = bytes((index & 0xFF for index in range(prefix_size)))
        appender.seed(image_origin, prefix, capacity)
        cursor = image_origin + prefix_size
        order = tuple(reversed(range(8))) if reverse else range(8)
        rows = []
        totals.update(images=1)
        for tag in order:
            split = bool((tag + slots) & 1)
            large_temporary = bool(reverse and tag & 2)
            hot, cold, references = metadata(probes, tag, split, mode, slots, cursor, code_offset=tag * 0x4000)
            assert len(cold) == (16 if split else 0)
            next_cursor, growth, spans = appender.append(tag, hot, cold, cursor, large_temporary)
            assert all(cursor <= rva < next_cursor for rva in references)
            totals.update(records=1, bytes=len(hot) + len(cold), cold_records=int(split),
                          relocations=len(references), buffer_growths=growth, large_temporary_vectors=int(large_temporary))
            rows.append(dict(kind=tag, spans=spans, reference_rvas=references, hot=hot.hex(), cold=cold.hex()))
            cursor = next_cursor
        image_sha256 = hashlib.sha256(appender.contents).hexdigest()
        result = dict(reverse=reverse, static_bt=mode, unwind_slots=slots, prefix_size=prefix_size,
                      initial_capacity=capacity, next_rva=cursor, image_sha256=image_sha256, rows=rows)
        digest.update(repr(result).encode("ascii"))
        if mode and slots and capacity in (0, 0x1000):
            witnesses.append(result)
    return dict(totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
                  components=["exception-writer-dispatch.json", "basic-unwind-metadata.json", "seh-image-metadata.json",
                              "fh3-split-metadata.json", "fh4-split-metadata.json"],
                  fixtures=["native metadata writers with supplied code and symbol placements",
                            "original writer continuation and append routine, with supplied temporary vector storage",
                            "C runtime heap and byte copy services"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
