"""Replay Intel's jump-table validation against synthetic image sections."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from .audit_intel_icp_index_vector import HEAP, IndexVectorProbe
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


SCAN, CLASSIFY = 0x2FAFB0, 0x2FE350
SIGNED_READ, UNSIGNED_READ = 0x7D4400, 0x7D4210
VERBOSITY, COOKIE, CHECK_COOKIE = 0x2218340, 0x215BEC0, 0x3BAB10
READER_BOUNDS = (0x7D4AD0, 0x7D4D58)
COOKIE_CHECK = (CHECK_COOKIE, CHECK_COOKIE + 0x15)
RANGES = {
    "scan_jump_table": (SCAN, 0x2FB6DE),
    "classify_table_from_memory": (CLASSIFY, 0x2FE582),
    "find_section": (0x2FF940, 0x2FFA34),
    "coff_section_kind": (0x3B3AE0, 0x3B3AF2),
    "check_code_section": (0x2EF940, 0x2EF99D),
    "find_containing_function": (0x2F9D70, 0x2F9E3C),
    "find_function_at_address": (0x2F9E40, 0x2FA03A),
    "find_related_function": (0x291AB0, 0x291B2D),
    "find_decoded_instruction": (0x29BD10, 0x29BE44),
    "record_destination": (0x304780, 0x3048D5),
    "move_address_vector": (0x292330, 0x2923CA),
    "read_signed_entry": (SIGNED_READ, 0x7D4545),
    "read_unsigned_entry": (UNSIGNED_READ, 0x7D43F9),
}
STACK, FIXTURES = 0x1300000, 0x1500000
ENTRY_SP, RETURN = STACK + 0x3808, STACK + 0x3A00
BC, TARGET, ASM, SECTION, SECTION_TREE, DATA_TREE, DATA, FUNCTION_TREE, RELOCATIONS = (
    FIXTURES + offset for offset in (0x0, 0x800, 0x900, 0x1000, 0x1200, 0x1300, 0x1400, 0x1800, 0x3800)
)
PC_SENTINEL, PC_BUCKETS, PC_NODES, RESULTS, FRAGMENT_FLAG, FRAGMENTS, RAW = (
    FIXTURES + offset for offset in (0x3C00, 0x4000, 0x4200, 0x5000, 0x5040, 0x5100, 0x6000)
)
TABLE, FUNCTION, FRAGMENT, UNRELATED = 0x140080000, 0x140010000, 0x140090000, 0x1400A0000
FUNCTION_SIZE = 0xA0
FUNCTION_END = FUNCTION + FUNCTION_SIZE
INSTRUCTIONS = FIXTURES + 0x8000


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x2FE3B8], 0) == VERBOSITY
    for site, mnemonic, operands in (
        (0x2FE377, "cmp", "ecx, 0x25"), (0x2FE37C, "cmp", "ecx, 0x26"),
        (0x2FE53C, "call", "0x2fafb0"), (0x2FE545, "mov", "al, 2"), (0x2FE56E, "call", "0x2fafb0"),
        (0x2FE57B, "mov", "al, 1"), (0x2FB0CC, "mov", "eax, 4"),
        (0x2FB364, "call", "0x7d4400"), (0x2FB374, "sub", "rdi, r8"), (0x2FB377, "add", "rdi, rdx"),
        (0x2FB3DE, "call", "0x7d4210"), (0x2FB59F, "call", "0x2f9e40"),
        (0x2FB6B1, "cmp", "rax, 2"), (0x2FB6B5, "setae", "al"),
    ):
        ins = instructions[site]
        assert (ins.mnemonic, ins.op_str) == (mnemonic, operands), hex(site)
    support = {
        hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
        for start, end in (READER_BOUNDS, COOKIE_CHECK, (COOKIE, COOKIE + 8))
    }
    return dict(ranges=ranges, support=support,
                synthetic_inputs=["sections", "data and function maps", "relocations", "table bytes"])


class JumpTableValidationProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        new_code = tuple(span for name, span in RANGES.items() if name != "coff_section_kind")
        map_ranges(self.machine, image, (*new_code, READER_BOUNDS), UC_PROT_READ | UC_PROT_EXEC)
        map_ranges(self.machine, image, ((COOKIE, COOKIE + 8),), UC_PROT_READ)
        start, end = RANGES["coff_section_kind"]
        self.machine.mem_write(start, read_rva(image, start, end - start))
        self.machine.mem_write(CHECK_COOKIE, read_rva(image, CHECK_COOKIE, COOKIE_CHECK[1] - CHECK_COOKIE))
        for base, size in ((STACK, 0x4000), (FIXTURES, 0xA000), (VERBOSITY & -0x1000, 0x1000)):
            self.machine.mem_map(base, size, UC_PROT_READ | UC_PROT_WRITE)
        self.put(VERBOSITY, "I", 0)
        self.machine.hook_add(UC_HOOK_CODE, self.note_scan, begin=SCAN, end=SCAN)
        for entry in (SIGNED_READ, UNSIGNED_READ):
            self.machine.hook_add(UC_HOOK_CODE, self.note_read, begin=entry, end=entry)

    def note_scan(self, uc, address, size, data):
        pic = uc.reg_read(UC_X86_REG_R8) & 0xFF
        bias, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x28, "q")
        self.scans.append((pic, bias))

    def note_read(self, uc, address, size, data):
        width = uc.reg_read(UC_X86_REG_R8) & 0xFFFFFFFF
        offset, = self.get(uc.reg_read(UC_X86_REG_RDX), "Q")
        self.reads.append((address == SIGNED_READ, width, self.section_start + offset))

    def seed_relocations(self, absolute, relative):
        put_address_tree(self, RELOCATIONS, ((entry - self.section_start, 0) for entry in absolute))
        self.put(BC + 0x100, "Q", PC_SENTINEL)
        self.put(BC + 0x110, "Q", PC_BUCKETS)
        self.put(BC + 0x128, "Q", 7)
        buckets = [[] for _ in range(8)]
        for i, entry in enumerate(relative):
            digest = 0xCBF29CE484222325
            for byte in struct.pack("<Q", entry):
                digest = ((digest ^ byte) * 0x100000001B3) & ((1 << 64) - 1)
            buckets[digest & 7].append((PC_NODES + 0x20 * i, entry))
        for i, bucket in enumerate(buckets):
            if not bucket:
                self.put(PC_BUCKETS + 0x10 * i, "QQ", PC_SENTINEL, PC_SENTINEL)
                continue
            self.put(PC_BUCKETS + 0x10 * i, "QQ", bucket[-1][0], bucket[0][0])
            following = PC_SENTINEL
            for node, entry in reversed(bucket):
                self.put(node + 8, "QQ", following, entry)
                following = node

    def prepare(self, payload, *, extent=None, data_extent=None, arch=0x26, section_kind=1, code=False,
                section_present=True, relocations=None, disassembled=None, fragment=False, related_set=0, collision=False,
                section_prefix=0x20):
        self.heap_cursor = HEAP
        self.allocations = {}
        self.reads = []
        self.scans = []
        self.machine.mem_write(FIXTURES, bytes(0x8000))
        self.section_start = TABLE - section_prefix
        self.put(BC + 0x78, "Q", SECTION_TREE)
        self.put(BC + 0xB0, "Q", FUNCTION_TREE)
        self.put(BC + 0x2D8, "Q", DATA_TREE)
        self.put(BC + 0x380, "Q", TARGET)
        self.put(BC + 0x3C0, "Q", ASM)
        self.put(BC + 0x421, "B", int(relocations is not None))
        self.put(TARGET + 0x20, "I", arch)
        self.put(TARGET + 0x34, "I", 3)
        self.put(ASM + 8, "I", 8)
        self.put(ASM + 0x10, "B", 1)
        self.put(SECTION, "Q", BC)
        limit = len(payload) if extent is None else extent
        self.put(SECTION + 0x38, "QQQQ", RAW, section_prefix + len(payload), self.section_start, section_prefix + limit)
        self.put(SECTION + 0x64, "II", section_kind, 4 if code else 0)
        self.put(SECTION + 0x70, "Q", RELOCATIONS)
        self.machine.mem_write(RAW + section_prefix, payload)
        put_address_tree(self, SECTION_TREE, ((self.section_start, SECTION),) if section_present else ())
        put_address_tree(self, DATA_TREE, ((TABLE, DATA),) if data_extent is not None else ())
        self.put(DATA + 0x30, "QQ", TABLE, data_extent or 0)
        functions = [(FUNCTION, 0)]
        if fragment:
            functions.append((FRAGMENT, 0))
        if collision:
            functions.append((FUNCTION_END, 0))
        mapping = put_address_tree(self, FUNCTION_TREE, functions, stride=0x500)
        for start, function in mapping.items():
            self.put(function + 0x60, "QQ", start, FUNCTION_SIZE)
            self.put(function + 0xA0, "Q", BC)
        current = mapping[FUNCTION]
        if disassembled is not None:
            assert len(disassembled) <= FUNCTION_SIZE
            self.put(current + 0x2B, "B", 1)
            self.put(current + 0x2F0, "Q", INSTRUCTIONS)
            put_address_tree(self, INSTRUCTIONS, ((offset, 0) for offset in disassembled))
        if fragment and related_set:
            child = mapping[FRAGMENT]
            self.put(FRAGMENTS, "Q", current)
            self.put(child + related_set, "QQII", FRAGMENTS, FRAGMENTS, 0, 1)
        self.seed_relocations(*(relocations or ((), ())))
        return current

    def call_table(self, entry, mode_or_function, function_or_bias):
        self.put(ENTRY_SP, "Q", RETURN)
        for reg, value in (
            (UC_X86_REG_RSP, ENTRY_SP), (UC_X86_REG_RCX, BC), (UC_X86_REG_RDX, TABLE),
            (UC_X86_REG_R8, mode_or_function), (UC_X86_REG_R9, function_or_bias & ((1 << 64) - 1)),
        ):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(entry, RETURN, count=40000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN
        return self.machine.reg_read(UC_X86_REG_RAX) & 0xFF

    def scan(self, raw, *, pic, bias=0, next_address=0, capacity=0, **metadata):
        payload = b"".join(struct.pack("<i" if pic else "<Q", value) for value in raw)
        current = self.prepare(payload, **metadata)
        storage = self.reserve(8 * capacity) if capacity else 0
        self.put(RESULTS, "QQQ", storage, storage, storage + 8 * capacity)
        self.put(ENTRY_SP + 0x28, "qQQQ", bias, next_address, RESULTS, FRAGMENT_FLAG)
        accepted = self.call_table(SCAN, int(pic), current)
        first, end, limit = self.get(RESULTS, "QQQ")
        assert first <= end <= limit and (end - first) % 8 == 0
        assert self.allocations.keys() == ({first} if first else set())
        assert self.scans == [(int(pic), bias)]
        width = 4 if pic else 8
        assert self.reads == [(pic, width, TABLE + width * i) for i in range(len(self.reads))]
        values = tuple(self.get(address, "Q")[0] for address in range(first, end, 8))
        return accepted, values, self.get(FRAGMENT_FLAG, "B")[0]

    def classify(self, raw, *, pic, bias=0, **metadata):
        payload = b"".join(struct.pack("<i" if pic else "<Q", value) for value in raw)
        current = self.prepare(payload, **metadata)
        result = self.call_table(CLASSIFY, current, bias)
        assert not self.allocations
        return result


def encode(values, pic, bias=0):
    if not pic:
        return values
    return tuple(0 if value == 0 else value - (TABLE - bias) for value in values)


def compare(probe):
    first, second = FUNCTION + 8, FUNCTION + 16
    patterns = (
        ((), 0, ()), ((first,), 0, (first,)), ((first, second), 1, (first, second)),
        ((first, first), 1, (first, first)), ((FUNCTION, first), 1, (FUNCTION, first)),
        ((first, FUNCTION_END), 1, (first, FUNCTION_END)), ((first, 0), 1, (first, FUNCTION_END)),
        ((FUNCTION, FUNCTION_END, 0), 0, (FUNCTION, FUNCTION_END, FUNCTION_END)),
        ((UNRELATED, first, second), 0, ()), ((first, UNRELATED, second), 0, (first,)),
        ((first, second, UNRELATED), 1, (first, second)),
        ((FUNCTION_END, first, 0, second), 1, (FUNCTION_END, first, FUNCTION_END, second)),
    )
    modes = ((False, 0), (True, -64), (True, 0), (True, 96))
    counts = dict(entry_rules=0, bounds=0, relocation_prefixes=0, function_metadata=0, trim=0, classification=0)
    for (pic, bias), (given, accepted, observed), capacity in product(modes, patterns, (0, 8)):
        assert probe.scan(encode(given, pic, bias), pic=pic, bias=bias, capacity=capacity) == (accepted, observed, 0)
        counts["entry_rules"] += 1

    given = (first, second, FUNCTION + 24)
    for pic, count in product((False, True), range(4)):
        width = 4 if pic else 8
        for options in (dict(extent=count * width + width - 1),
                        dict(data_extent=count * width if count else 1),
                        dict(next_address=TABLE + count * width)):
            assert probe.scan(encode(given, pic), pic=pic, **options) == (int(count >= 2), given[:count], 0)
            counts["bounds"] += 1
        assert probe.scan(encode(given, pic), pic=pic, data_extent=0) == (1, given, 0)
        counts["bounds"] += 1
    for pic, present in product((False, True), range(8)):
        width = 4 if pic else 8
        locations = tuple(TABLE + width * i for i in range(3) if present & (1 << i))
        relocations = ((), locations) if pic else (locations, ())
        prefix = next((i for i in range(3) if not (present & (1 << i))), 3)
        assert probe.scan(encode(given, pic), pic=pic, relocations=relocations) == (
            int(prefix >= 2), given[:prefix], 0,
        )
        counts["relocation_prefixes"] += 1
        if locations:
            assert probe.scan(encode(given, pic), pic=pic, relocations=relocations[::-1]) == (0, (), 0)
            counts["relocation_prefixes"] += 1

    for pic in (False, True):
        for definitions in ((8,), (8, 16), (16, 24)):
            prefix = next((i for i, value in enumerate(given) if value - FUNCTION not in definitions), 3)
            assert probe.scan(encode(given, pic), pic=pic, disassembled=definitions) == (
                int(prefix >= 2), given[:prefix], 0,
            )
            counts["function_metadata"] += 1
        outside = (first, FRAGMENT + 8, second)
        for relation in (0, 0x150, 0x180):
            expected = (1, outside, 1) if relation else (0, (first,), 0)
            assert probe.scan(encode(outside, pic), pic=pic, fragment=True, related_set=relation) == expected
            counts["function_metadata"] += 1
        for collision in (False, True):
            trailing = (first, FUNCTION_END, second, FUNCTION_END, 0)
            expected = trailing[:3] if not pic and collision else (*trailing[:-1], FUNCTION_END)
            assert probe.scan(encode(trailing, pic), pic=pic, collision=collision) == (1, expected, 0)
            counts["trim"] += 1
    assert probe.scan((first, 0), pic=False, collision=True) == (1, (first,), 0)
    counts["trim"] += 1

    for pic, bias in ((False, 0), (True, -64), (True, 0), (True, 96)):
        value = probe.classify(encode(given, pic, bias), pic=pic, bias=bias)
        assert value == (2 if pic else 1)
        assert probe.scans == ([(1, bias)] if pic else [(1, bias), (0, 0)])
        counts["classification"] += 1
    for options in (dict(arch=0x24), dict(section_kind=8), dict(code=True), dict(section_present=False)):
        assert probe.classify(encode(given, True), pic=True, **options) == 0 and not probe.scans
        counts["classification"] += 1
    assert probe.classify(encode((first,), True), pic=True) == 0 and probe.scans == [(1, 0), (0, 0)]
    counts["classification"] += 1
    return counts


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(JumpTableValidationProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
