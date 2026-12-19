"""Replay Intel's memory-slot construction through the target-address guard builder."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP,
    UC_X86_REG_RSI, UC_X86_REG_RSP,
)

from .audit_intel_icp_builders import RELATIVIZER
from .audit_intel_icp_index_vector import (
    ASM_INFO, BUILDER, CONTEXT, DESTINATIONS, FETCH, FETCH_LOAD, IMMEDIATE, INPUT, LOCATION, MARKER,
    OPERANDS, REGISTER, RESULT, SOURCE, SOURCE_COPY, TARGETS,
)
from .audit_intel_icp_jump_targets import JUMP_TABLE, JumpTargetProbe, R11
from .audit_intel_icp_target_vector import TARGET_BUILDER, TARGET_SLOT, VTABLE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


START, EMPTY_STOP, DISPATCH, STOP = 0x35BCE7, 0x35BE70, 0x35C29D, 0x35C398
OLD_SEQUENCE, VERBOSITY = 0x2207648, 0x2218340
SYMBOL_PREFIX = b"FunctionDataOfSymbol0x"
STREAM_VTABLE, STREAM_WRITE = 0x1EC5B18, 0x2C1E10
RANGES = {
    "build_memory_targets": (START, 0x35BE7D),
    "select_and_call_builder": (DISPATCH, 0x35C35B),
    "move_builder_result": (0x35C35B, STOP),
    "intern_symbol": (0x288100, 0x288535),
    "render_twine": (0x2C29F0, 0x2C2A91),
    "format_twine_child": (0x2C2630, 0x2C279D),
    "write_hexadecimal": (0x2BD530, 0x2BD663),
    "write_small_vector": (STREAM_WRITE, 0x2C1E77),
    "string_map_insert": (0x28CDA0, 0x28CF2A),
    "string_map_bucket": (0x32E9B0, 0x32EAD0),
    "string_map_grow": (0x32E850, 0x32E99C),
    "copy_data_payload": (0x1ED450, 0x1ED50E),
    "grow_function_data": (0x360940, 0x360B37),
    "move_function_data": (0x361990, 0x361A0C),
    "grow_slot_vector": (0x280930, 0x280A7C),
}
OTHER_CODE = (
    (0x275A50, 0x275AA5), (0x2C2BE0, 0x2C2C5D), (0x2C0200, 0x2C0232),
    (0x2C0040, 0x2C005A), (0x2C0590, 0x2C0693), (0x2C1070, 0x2C10D3),
    (0x32ED20, 0x32ED44), (0x56F4D0, 0x56FAE6), (0x55D920, 0x55D9D0),
)
EXISTING_PAGES = ((DISPATCH, STOP), (0x281BD0, 0x281CFE), (0x3BAB10, 0x3BAB25))
TABLES = ((0x288538, 0x288554), (0x2C27A0, 0x2C27D8))
READ_ONLY = (
    (0x1753F70, 0x1753FA0), (STREAM_VTABLE + 0x40, STREAM_VTABLE + 0x48),
    (0x1BF79B0, 0x1BF7A30), (0x1EEAA00, 0x1EEAA00 + len(SYMBOL_PREFIX) + 1),
    (0x215BEC0, 0x215BEC8),
)
RUNTIME_CALLBACKS = {"strlen": 0x172D390, "memcmp": 0x172C660, "calloc": 0x1706DC0}
FUNCTION, BC = INPUT + 0x2600, INPUT + 0x2200
STACK = 0x1300000
FRAME = STACK + 0x3000
SP, SYMBOL_POOL = FRAME - 0x100, STACK + 0x4000
DATA_RECORD_SIZE = 0x30


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    prefix = rip_target(instructions[0x35BD05], 1)
    assert image.get_string_at_rva(prefix) == SYMBOL_PREFIX
    assert rip_target(instructions[0x35BE70], 0) == VERBOSITY
    assert rip_target(instructions[0x35C2FD], 1) == OLD_SEQUENCE
    for site, mnemonic, operands in (
        (0x35BD2E, "mov", "rax, qword ptr [rcx + rbx*8]"),
        (0x35BD5C, "mov", "word ptr [rbp + 0x4a0], 0xf03"),
        (0x35BD65, "call", "0x288100"),
        (0x35BDAB, "mov", "byte ptr [rbx], 1"),
        (0x35BDCD, "add", "qword ptr [rdi + 0x18], 0x30"),
        (0x35BDE2, "call", "0x360940"),
        (0x35BE13, "call", "0x280930"),
        (0x35C317, "mov", "r10, qword ptr [rax + 0x9a8]"),
        (0x35C343, "lea", "rax, [rbp + 0x80]"),
        (0x35C358, "call", "r10"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    base = image.OPTIONAL_HEADER.ImageBase
    for address, function in ((VTABLE + TARGET_SLOT, TARGET_BUILDER), (STREAM_VTABLE + 0x40, STREAM_WRITE)):
        assert struct.unpack("<Q", read_rva(image, address, 8)) == (base + function,)
    mapped = {
        hex(start): dict(end_rva=end, sha256=hashlib.sha256(read_rva(image, start, end - start)).hexdigest())
        for start, end in (*OTHER_CODE, *EXISTING_PAGES, *TABLES, *READ_ONLY)
    }
    return dict(ranges=ranges, mapped=mapped, runtime_callbacks=RUNTIME_CALLBACKS)


class JumpMemoryProbe(JumpTargetProbe):
    def __init__(self, image):
        super().__init__(image)
        new_code = tuple(span for span in RANGES.values() if not DISPATCH <= span[0] < STOP)
        map_ranges(self.machine, image, (*new_code, *OTHER_CODE, *TABLES), UC_PROT_READ | UC_PROT_EXEC)
        for start, end in EXISTING_PAGES:
            self.machine.mem_write(start, read_rva(image, start, end - start))
        map_ranges(self.machine, image, READ_ONLY, UC_PROT_READ)
        self.put(STREAM_VTABLE + 0x40, "Q", STREAM_WRITE)
        self.machine.mem_map(STACK, 0x8000, UC_PROT_READ | UC_PROT_WRITE)
        for address in (VERBOSITY, OLD_SEQUENCE):
            self.machine.mem_map(address & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for name, address in RUNTIME_CALLBACKS.items():
            if name != "memcmp":
                self.machine.mem_map(address & -0x1000, 0x1000, UC_PROT_EXEC | UC_PROT_READ)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, getattr(self, name), begin=address, end=address)
        self.put(BC + 0x360, "Q", CONTEXT)
        self.put(BC + 0x3E8, "Q", BUILDER)
        self.put(VERBOSITY, "I", 0)

    def strlen(self, uc, address, size, data):
        string = bytes(uc.mem_read(uc.reg_read(UC_X86_REG_RCX), 64))
        uc.reg_write(UC_X86_REG_RAX, string.index(0))

    def memcmp(self, uc, address, size, data):
        length = uc.reg_read(UC_X86_REG_R8)
        lhs = uc.mem_read(uc.reg_read(UC_X86_REG_RCX), length)
        rhs = uc.mem_read(uc.reg_read(UC_X86_REG_RDX), length)
        uc.reg_write(UC_X86_REG_RAX, (lhs > rhs) - (lhs < rhs))

    def calloc(self, uc, address, size, data):
        allocation = self.reserve(uc.reg_read(UC_X86_REG_RCX) * uc.reg_read(UC_X86_REG_RDX))
        uc.reg_write(UC_X86_REG_RAX, allocation)

    def prepare_symbol_context(self):
        self.machine.mem_write(SYMBOL_POOL, bytes(0x4000))
        self.put(CONTEXT, "I", 3)  # COFF object environment
        self.put(CONTEXT + 0xE8, "QQ", SYMBOL_POOL + 0x1000, SYMBOL_POOL + 0x4000)
        self.put(CONTEXT + 0x5C0, "QIIIIQ", 0, 0, 0, 0, 0x18, SYMBOL_POOL)
        self.put(SYMBOL_POOL + 8, "QQ", SYMBOL_POOL + 0x80, SYMBOL_POOL + 0x1000)
        self.put(ASM_INFO + 0x58, "QQ", 0, 0)
        self.put(CONTEXT + 0x7BB, "B", 1)

    def seed_function_data(self, capacity):
        self.put(FUNCTION + 0x10, "QQQ", 0, 0, 0)
        if not capacity:
            return (), None
        begin = self.reserve(DATA_RECORD_SIZE * capacity)
        payload = self.reserve(16)
        self.put(payload, "QQ", 0xABC, 0xDEF)
        record = (0, DESTINATIONS + 0x60, payload, payload + 16, payload + 16, DESTINATIONS + 0x80)
        self.put(begin, "B7x5Q", *record)
        self.put(FUNCTION + 0x10, "QQQ", begin, begin + DATA_RECORD_SIZE, begin + DATA_RECORD_SIZE * capacity)
        return (record,), payload

    def run_memory_slots(self, targets, fetch, seeded_capacity, *, old_sequence):
        self.prepare_inputs(0, targets, fetch)
        self.prepare_symbol_context()
        self.index_lookups = 0
        self.annotation_values = []
        self.put(FRAME + 0x10, "QQQ", *self.get(TARGETS, "QQQ"))
        self.put(FRAME - 0x20, "QQ", 1, FUNCTION)
        self.put(FRAME - 0x3C, "I", 0)
        self.put(FRAME + 0x40, "6Q", 0, 0, 0, *self.get(FETCH, "QQQ"))
        self.put(FRAME + 0x80, "3Q", 0, 0, 0)
        self.put(FRAME + 0xD8, "3Q", 0, 0, 0)
        self.put(SP + 0x58, "QQQQ", 0, 1, BC, SOURCE)
        self.put(OLD_SEQUENCE, "B", int(old_sequence))
        self.put(RELATIVIZER, "B", 0)
        seeded, payload = self.seed_function_data(seeded_capacity)
        for reg, value in ((UC_X86_REG_RBP, FRAME), (UC_X86_REG_RSP, SP), (UC_X86_REG_RSI, 0)):
            self.machine.reg_write(reg, value)
        stop = STOP if targets else EMPTY_STOP
        self.machine.emu_start(START, stop, count=50000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == stop

        first, end, limit = self.get(FUNCTION + 0x10, "QQQ")
        assert first <= end <= limit and end - first == DATA_RECORD_SIZE * (len(seeded) + len(targets))
        records = tuple(self.get(i, "B7x5Q") for i in range(first, end, DATA_RECORD_SIZE))
        assert records[:len(seeded)] == seeded
        if payload:
            assert self.get(payload, "QQ") == (0xABC, 0xDEF)
        begin, end, limit = self.get(FRAME + 0x80, "QQQ")
        assert begin <= end <= limit and end - begin == 8 * len(targets)
        if not targets:
            assert begin == end == limit == 0 and self.get(CONTEXT + 0x5C0, "Q") == (0,)
            assert self.index_lookups == 0
            return (), (), 0

        slots = tuple(self.get(i, "Q")[0] for i in range(begin, end, 8))
        assert records[len(seeded):] == tuple((1, symbol, 0, 0, 0, slot) for (symbol, _), slot in zip(targets, slots))
        for (symbol, _), slot in zip(targets, slots):
            entry, = self.get(slot - 8, "Q")
            length, interned = self.get(entry, "QQ")
            name = SYMBOL_PREFIX + f"{symbol:x}".encode("ascii")
            assert interned == slot and bytes(self.machine.mem_read(entry + 0x18, length + 1)) == name + b"\0"
        table, buckets, entries = self.get(CONTEXT + 0x5C0, "QII")
        assert entries == len(set(slots)) == len({symbol for symbol, _ in targets})

        assert self.machine.reg_read(UC_X86_REG_RAX) == FRAME + 0xD8
        assert self.get(FRAME + 0xD8, "QQQ") == (0, 0, 0)
        assert self.index_lookups == 1 and not self.annotation_values
        self.put(RESULT, "QQQ", *self.get(FRAME + 0x128, "QQQ"))
        for address in (first, begin, table, payload):
            if address:
                self.allocations.pop(address)
        return slots, self.result_blocks(), buckets


def compare(probe):
    for instruction, operands in ((SOURCE, OPERANDS), (SOURCE_COPY, OPERANDS + 0x200)):
        probe.put_instruction(instruction, operands, 0x7A7, 0, LOCATION,
                              ((REGISTER, R11), (MARKER, 0), (IMMEDIATE, JUMP_TABLE)))
    probe.put_instruction(FETCH_LOAD, OPERANDS + 0x100, 0x9EE, 1, LOCATION + 1,
                          ((REGISTER, R11), (IMMEDIATE, 42)))
    patterns = (
        ((DESTINATIONS, 1 << 36),),
        ((DESTINATIONS, -96), (DESTINATIONS + 0x20, 1 << 40), (DESTINATIONS, 128)),
        tuple((DESTINATIONS + 0x20 * i, i * 4096) for i in range(5)),
        tuple((DESTINATIONS + 0x20 * i, i * 4096) for i in range(14)),
    )
    counts = dict(empty=0, legacy_memory=0, immediate=0, rehashed=0, appended_records=0)
    for capacity in (0, 1, 8):
        assert probe.run_memory_slots((), (), capacity, old_sequence=True) == ((), (), 0)
        counts["empty"] += 1
    for targets, fetch, capacity, old in product(patterns, ((), (SOURCE, FETCH_LOAD, SOURCE_COPY, SOURCE)),
                                                 (0, 1, 8), (False, True)):
        slots, blocks, buckets = probe.run_memory_slots(targets, fetch, capacity, old_sequence=old)
        assert buckets == (32 if len(targets) > 12 else 16)
        assert len(blocks) == len(targets) + 1
        assert tuple(label for label, _ in blocks) == (0, *probe.labels)
        for i, (symbol, _) in enumerate(targets):
            comparison, branch = blocks[i][1]
            assert branch[:3] == ("JCC_1", 0, LOCATION) and branch[3][1:] == ((IMMEDIATE, 4),)
            assert probe.symbol_value(branch[3][0]) == symbol
            args = comparison[3]
            if old:
                assert comparison[:3] == ("CMP64rm", 0, LOCATION)
                assert args[:4] == ((REGISTER, R11), (REGISTER, 0x3A), (IMMEDIATE, 1), (REGISTER, 0))
                assert args[5:] == ((REGISTER, 0),) and probe.symbol_value(args[4]) == slots[i]
            else:
                assert comparison[:3] == ("CMP64ri32", 0, LOCATION)
                assert args[:-1] == ((REGISTER, R11),) and probe.symbol_value(args[-1]) == symbol
        fallback = tuple(address for address in fetch if address != SOURCE) + (SOURCE,)
        assert blocks[-1][1] == tuple(probe.instruction(address) for address in fallback)
        counts["legacy_memory" if old else "immediate"] += 1
        counts["rehashed"] += int(buckets == 32)
        counts["appended_records"] += len(targets)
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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(JumpMemoryProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
