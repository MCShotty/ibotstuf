"""Follow native FH4 catch records into the emitted metadata and relocation list."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_fh4_catch_emission import FRAME, POINTERS, STAGED, FH4CatchEmissionProbe
from .audit_intel_fh4_header import OUT, SP, compress
from .audit_intel_fh4_lift import ALLOCATE, RETURN, Catch, U32
from .audit_intel_fh4_type_data import TYPES
from .audit_intel_fh4_writer_binding import HANDLER, WORK, WRITER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


STAGE_COUNT, COUNT_DONE = 0x125539, 0x125639
COPY_CATCHES, COPY_DONE, COPY_RANGE = 0x126654, 0x126769, 0x11EA80
RANGES = {
    "stage_fh4_catch_count": (STAGE_COUNT, COUNT_DONE),
    "copy_fh4_catch_groups": (COPY_CATCHES, COPY_DONE),
    "copy_range_and_export_reference_offsets": (COPY_RANGE, 0x11ED7F),
}
LAYOUT, RELOCATIONS, COUNT_ROW, DESTINATION = (WORK + offset for offset in (0xDA00, 0xDC00, 0xDE00, 0xF000))
RELOCATION_HEADER, ALLOCATION, SECTION = LAYOUT + 0x40, LAYOUT + 0x10, LAYOUT + 0x20


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x125539, "rax, qword ptr [r12 + 0x18]"), (0x125630, "dword ptr [rdx + 0x30], eax"),
        (0x1266B3, "0x203ad0"), (0x126733, "qword ptr [rsp + 0x20], rax"),
        (0x126742, hex(COPY_RANGE)), (0x11EB02, "qword ptr [r12 + r11*8], r9"),
        (0x11EB42, "qword ptr [r13 + r8*8], rcx"), (0x11EB9A, "esi, dword ptr [rbp - 8]"),
        (0x11EB9D, "esi, dword ptr [rbp + 0x14]"), (0x11ED26, "0x172c760"), (0x11ED56, "0x203ad0"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class FH4CatchCopyProbe(FH4CatchEmissionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (COPY_DONE, COPY_DONE + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def copy_catches(self, records, *, mode, placement, preexisting, spare_capacity):
        obj, _ = self.read(OUT, "2Q")
        try_record, = self.vector(obj + 0x58, 40, set())
        packed_count = compress(len(records))
        before, = self.read(FRAME + 0x284, "I")
        self.machine.mem_write(COUNT_ROW, b"\xa5" * 0x34)
        self.machine.reg_write(x86.UC_X86_REG_R12, try_record)
        self.machine.reg_write(x86.UC_X86_REG_R15, COUNT_ROW)
        self.machine.emu_start(STAGE_COUNT, COUNT_DONE, count=1_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == COUNT_DONE
        assert self.read(COUNT_ROW + 0x30, "I") == (len(packed_count),)
        assert self.read(FRAME + 0x284, "I") == (before + len(packed_count),)

        cursor, section_base, section_rva, adjustment = placement
        self.put(FRAME + 0x80, "Q", COUNT_ROW)
        self.put(FRAME + 0xA0, "Q", STAGED)
        self.put(FRAME + 0x1C8, "Q", 1)
        self.put(FRAME + 0x268, "Q", obj)
        self.put(FRAME + 0x274, "I", adjustment)
        self.put(ALLOCATION, "Q", cursor)
        self.put(SECTION, "I4xI", section_base, section_rva)
        self.put(WRITER + 0x28, "Q", RELOCATION_HEADER)
        if spare_capacity:
            relocation_base, relocation_limit = RELOCATIONS, COUNT_ROW
        elif preexisting:
            self.put(SP, "Q", RETURN)
            assert not self.run(ALLOCATE, RETURN, len(preexisting) * 4, 0, 0, 0)
            relocation_base = self.machine.reg_read(x86.UC_X86_REG_RAX)
            relocation_limit = relocation_base + len(preexisting) * 4
        else:
            relocation_base = relocation_limit = 0
        self.put(RELOCATION_HEADER + 0x38, "3Q", relocation_base, relocation_base + len(preexisting) * 4, relocation_limit)
        if preexisting:
            self.put(relocation_base, f"{len(preexisting)}I", *preexisting)
        original_releases = self.released
        self.machine.mem_write(DESTINATION, b"\xcc" * 0x300)

        first, last, limit = self.read(WRITER + 8, "3Q")
        tracked = self.read(first, f"{(last - first) // 8}Q")
        outside = (COUNT_ROW + 0x1C, STAGED + 0x7C0)
        pending = (outside[0], *tracked, outside[1])
        self.put(POINTERS, f"{len(pending)}Q", *pending)
        self.put(WRITER + 0x10, "Q", POINTERS + len(pending) * 8)
        for register, value in (
            (x86.UC_X86_REG_RSP, SP - 8), (x86.UC_X86_REG_RBP, FRAME), (x86.UC_X86_REG_R14, DESTINATION),
            (x86.UC_X86_REG_R12, ALLOCATION), (x86.UC_X86_REG_R13, SECTION),
        ):
            self.machine.reg_write(register, value)
        self.machine.emu_start(COPY_CATCHES, COPY_DONE, count=26_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == COPY_DONE

        staged = bytearray(packed_count)
        expected = []
        output_rva = DESTINATION - cursor - section_base + section_rva + adjustment
        for record in records:
            payload = bytes.fromhex(record["encoded"])
            if mode:
                fields = record["fields"][int(bool(record["source_header"] & 2)):]
                expected.extend((output_rva + len(staged) + offset) & U32 for offset in fields)
            staged.extend(payload)
        raw = bytes(self.machine.mem_read(DESTINATION, len(staged) + 1))
        assert raw == staged + b"\xcc"
        assert self.machine.reg_read(x86.UC_X86_REG_RBX) == DESTINATION + len(staged)
        assert self.read(WRITER + 8, "3Q") == (first, first + 8 * len(outside), limit)
        assert self.read(first, "2Q") == outside
        length = len(preexisting) + len(expected)
        capacity, growths = (relocation_limit - relocation_base) // 4, 0
        for size in range(len(preexisting) + 1, length + 1):
            if size > capacity:
                capacity = max(size, capacity + capacity // 2)
                growths += 1
        first, end, limit = self.read(RELOCATION_HEADER + 0x38, "3Q")
        assert end == first + length * 4 and limit == first + capacity * 4
        assert self.released - original_releases == growths - int(growths > 0 and not relocation_base)
        if growths:
            assert self.allocations[first] == capacity * 4 and relocation_base not in self.allocations
        else:
            assert first == relocation_base
        if length:
            assert self.read(first, f"{length}I") == (*preexisting, *expected)
        return raw[:-1].hex(), tuple(expected), growths


def compare(image):
    probe, totals, witnesses, digest = FH4CatchCopyProbe(image), Counter(), [], hashlib.sha256()
    data = {TYPES[0]: struct.pack("<2Q", WORK, 0) + b".copy_fixture\0"}
    catches = (
        Catch(0x22, HANDLER, type_rva=TYPES[0], continuations=(7, 32)),
        Catch(0, HANDLER),
        Catch(0x15, HANDLER, 0x100, stack_slot=0x202020, continuations=(7,)),
        Catch(7, HANDLER, 0x10000004, TYPES[0], 0x51),
        Catch(0x20, HANDLER, continuations=(32, 7)),
        Catch(4, HANDLER, stack_slot=0x5000),
    )
    layouts = ((0x180010000, 27, (4, 4)), (0x7FFAABCD0010, 0x301, (0x11, 0x491)))
    placements = ((DESTINATION - 0x400, 0x250, 0xA00, 0x1000), (DESTINATION + 0x30, 0x2100, 0x3700, 0x20),
                  (DESTINATION - 0x30, 0x11000, 0x500, 0x10))
    for gs, mode, count, layout, placement, preexisting, spare_capacity in product(
        (False, True), (False, True), (1, 3, 6), layouts, placements, ((), (0x57, 0xB2)), (False, True),
    ):
        staged, _ = probe.placed_catches(data, catches[:count], gs=gs, mode=mode, covered=(), exact_handler=True, layout=layout)
        raw, relocations, growths = probe.copy_catches(staged, mode=mode, placement=placement, preexisting=preexisting,
                                                      spare_capacity=spare_capacity)
        witness = dict(gs=gs, writer_mode=mode, count=count, layout=layout, placement=placement, preexisting=preexisting,
                       spare_capacity=spare_capacity, catch_group=raw, reference_rvas=relocations, vector_growths=growths)
        totals.update(replays=1, catches=count, bytes=len(raw) // 2, appended_references=len(relocations), retained_fields=2,
                      vector_growths=growths)
        digest.update(repr(witness).encode("ascii"))
        if not gs and layout == layouts[0] and placement == placements[0] and preexisting:
            witnesses.append(witness)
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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["fh4-catch-emission.json"],
                  fixtures=["native catch count and staged rows from lifted and bound metadata",
                            "supplied buffer origins and empty, full or preallocated reference lists"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
