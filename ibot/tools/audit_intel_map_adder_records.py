"""Replay the memory-access profile worker over annotated symbolic data references."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_aggressive_index import EAX, RAX
from .audit_intel_icp_index_fetch import IndexFetchProbe, STRING_HASH
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_pic_classification import RIP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_function_order import COOKIE, RANGES as COOKIE_RANGES
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


WORKER, CALLBACK = 0x388570, 0x1B6ECE8
ANNOTATION_NAME, ANNOTATION_TAG, SKIP_LEA = 0x1F4BD80, 0x42, 0x215BA68
METHODS = {0x110: 0x39BA60, 0x118: 0x39BAA0, 0x120: 0x39BCE0, 0x128: 0x39BCF0, 0x5C8: 0x3A2200}
RANGES = {
    "visit_function_instructions_and_append_data_profile_records": (WORKER, 0x388B71),
    "visit_function_from_shared_scheduler": (0x388F50, 0x388F59),
    "parse_all_digits_after_the_data_prefix": (0x2BDEF0, 0x2BDF18),
    "read_memory_access_width": (0x39BA60, 0x39BA92),
    "read_memory_alignment": (0x39BAA0, 0x39BB89),
    "check_stack_cookie": COOKIE_RANGES["check_stack_cookie"],
}
SUPPORT = ((0x2BD000, 0x2BF000), (0x307000, 0x308000), (0x39B000, 0x39C000), (0x3A0000, 0x3A3000))
MOVES = {4: (0x9DF, EAX), 8: (0x9F0, RAX)}


def memory_width_tables(image, opcodes):
    for opcode in opcodes:
        entry = 0x1B708D0 + 4 * opcode
        offset, = struct.unpack("<I", read_rva(image, entry, 4))
        descriptor = 0x1B83E80 + 2 * offset
        yield entry, entry + 4
        yield descriptor, descriptor + 8


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    assert struct.unpack("<Q", read_rva(image, CALLBACK + 0x10, 8)) == (base + 0x388F50,)
    assert image.get_string_at_rva(rip_target(instructions[0x3885D9], 1)) == b"MemoryAccessProfile"
    assert rip_target(instructions[0x388623], 0) == SKIP_LEA
    for slot, entry in METHODS.items():
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8)) == (base + entry,)
    for site, mnemonic, operands in (
        (0x3886A6, "cmp", "dword ptr [rax + 0x18], 0x41544144"), (0x3886B3, "cmp", "word ptr [rax + 0x1c], 0x7461"),
        (0x3888CD, "sub", "ecx, 0x6164722e"), (0x3888F8, "cmp", "rax, -1"), (0x38894B, "call", "0x2bdef0"),
        (0x3889B4, "mov", "eax, r15d"), (0x388A6B, "inc", "dword ptr [r13 + 0x10]"),
        (0x388B46, "inc", "dword ptr [rax + 0x10]"), (0x388B4D, "mov", "byte ptr [rax + 0x102], 1"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["existing typed MemoryAccessProfile annotation and symbol name index",
                                         "decoded RIP-relative moves and block counts",
                                         "runtime annotation-name lookup, allocation and byte movement"])


class MapAdderRecordProbe(IndexFetchProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((COOKIE, COOKIE + 8), (ANNOTATION_NAME, ANNOTATION_NAME + 20),
                                        *memory_width_tables(image, (opcode for opcode, _ in MOVES.values()))),
                   UC_PROT_READ, reuse_pages=True)
        self.put(SKIP_LEA, "B", 0)
        for slot, entry in METHODS.items():
            self.put(VTABLE + slot, "Q", entry)

    def intern_name(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER
        assert self.get(uc.reg_read(UC_X86_REG_RDX), "2Q") == (ANNOTATION_NAME, 19)
        uc.reg_write(UC_X86_REG_RAX, ANNOTATION_TAG)

    def prepare_data_symbol(self, context, name, section, lookup):
        symbol, text, entry, data, section_record, expression, buckets = (
            self.reserve(size) for size in (0x30, 0x60, 0x60, 0x60, 0x50, 0x30, 0x100)
        )
        self.put(symbol, "Q", text)
        self.put(symbol + 16, "B", 1)
        self.put(text, "Q", len(name))
        self.machine.mem_write(text + 0x18, name + b"\0")
        self.put(section_record + 0x18, "2Q", len(section), 15)
        self.machine.mem_write(section_record + 8, section + b"\0")
        self.put(data + 0x28, "Q", section_record)
        self.put(expression, "B3xI2Q", 2, 0, 0, symbol + 8)
        self.put(context + 0x2C0, "Q4I", buckets, 8, int(lookup), 0, 0x10)
        if lookup:
            self.put(entry, "2Q", text + 0x18, len(name))
            digest = self.call(STRING_HASH, ((UC_X86_REG_RCX, entry),), count=5000)
            self.put(entry, "2Q", len(name), data)
            self.machine.mem_write(entry + 0x10, name + b"\0")
            bucket = digest & 7
            self.put(buckets + 8 * bucket, "Q", entry)
            self.put(buckets + 8 * 9 + 4 * bucket, "I", digest)
        return expression, data

    def prepare_inputs(self, name, section, lookup, blocks, width, initial, *, with_profile=True):
        self.heap_cursor, self.allocations = self.heap_base, {}
        function, context, state = (self.reserve(size) for size in (0x440, 0x440, 0x20))
        profile = self.reserve(0x100) if with_profile else 0
        owned = self.reserve(8 * len(blocks)) if blocks else 0
        self.put(function + 0xA0, "Q", context)
        self.put(function + 0x3E0, "Q2I", owned, len(blocks), len(blocks))
        self.put(context + 0x3E8, "Q", BUILDER)
        self.put(state + 0x10, "I", initial)
        expression, data = self.prepare_data_symbol(context, name, section, lookup)
        opcode, register = MOVES[width]
        operands = ((REGISTER, register), (REGISTER, RIP), (IMMEDIATE, 1), (REGISTER, 0),
                    (SYMBOL, expression), (REGISTER, 0))
        if with_profile:
            self.put(profile + 0x10, "Q2I", profile + 0x20, 0, 4)
            operands += ((MARKER, 0), (IMMEDIATE, (ANNOTATION_TAG << 56) | profile))
        instructions = []
        for i, (count, repetitions) in enumerate(blocks):
            block = self.reserve(0xC0)
            code = self.reserve(32 * repetitions + 16) if repetitions else 0
            self.put(owned + 8 * i, "Q", block)
            self.put(block, "3Q", code, code + 32 * repetitions, code + 32 * repetitions)
            self.put(block + 0x98, "Q", count)
            for j in range(repetitions):
                payload = self.reserve(16 * len(operands))
                instruction = code + 32 * j
                self.put_instruction(instruction, payload, opcode, 0, 0x4000 + j, operands)
                instructions.append(instruction)
        return function, state, profile, data, instructions

    def visit(self, state, function):
        self.call(WORKER, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, function)), count=400_000)

    def records(self, profile, data):
        pointer, size, capacity = self.get(profile + 0x10, "Q2I")
        assert size <= capacity and (pointer == profile + 0x20) == (capacity == 4)
        rows = []
        for i in range(size):
            record, address, count = self.get(pointer + 24 * i, "3Q")
            assert record == data
            rows.append((address, count))
        return tuple(rows), capacity

    def scan(self, name, section, lookup, blocks, width, initial):
        function, state, profile, data, _ = self.prepare_inputs(name, section, lookup, blocks, width, initial)
        self.visit(state, function)
        rows, capacity = self.records(profile, data)
        modified, = self.get(state + 0x10, "I")
        has_profile, = self.get(function + 0x102, "B")
        assert modified == (initial + bool(rows)) & 0xFFFFFFFF and has_profile == bool(rows)
        return rows, self.get(data + 0x38, "QH"), capacity


def compare(image):
    probe = MapAdderRecordProbe(image)
    cases = (
        (b"DATAat0x1234", b".rdata", True, 0x1234), (b"DATAatxxA7FE", b".rdata", True, 0xA7FE),
        (b"DATAat0xFFFFFFFFFFFFFFFF", b".rdata", True, UNKNOWN_COUNT),
        (b"DATAat0x10000000000000000", b".rdata", True, None),
        (b"DATAat0x123Z", b".rdata", True, None), (b"DATAat0x", b".rdata", True, None),
        (b"DATAat0x1234", b".data", True, None), (b"DATAat0x1234", b".RDATA", True, None),
        (b"DATAat0x1234", b".rdata", False, None), (b"DATABt0x1234", b".rdata", True, None),
    )
    fixtures = ((), ((64, 0),), ((73, 1),), ((0x100000001, 2), (UNKNOWN_COUNT, 3), (0x10000, 1)))
    witnesses, grown, records = [], 0, 0
    for (name, section, lookup, address), blocks, width, initial in product(cases, fixtures, MOVES, (0, 0xFFFFFFFF)):
        expected = tuple((address, 0 if count == UNKNOWN_COUNT else count & 0xFFFFFFFF)
                         for count, length in blocks for _ in range(length) if address is not None)
        actual, dimensions, capacity = probe.scan(name, section, lookup, blocks, width, initial)
        assert actual == expected and dimensions == ((width, width) if expected else (0, 0)), (name, blocks, actual, dimensions)
        grown += capacity > 4
        records += len(actual)
        if initial == 0 and blocks == fixtures[-1]:
            witnesses.append(dict(name=name.decode("ascii"), section=section.decode("ascii"), symbol_found=lookup,
                                  width=width, rows=actual, data_dimensions=dimensions, capacity=capacity))
    return dict(cases=len(cases) * len(fixtures) * len(MOVES) * 2, records=records, grown_vectors=grown, witnesses=witnesses)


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
