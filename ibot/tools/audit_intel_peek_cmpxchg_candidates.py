"""Replay the native PeekCmpxchg candidate walk and memory operand decoding."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RIP, UC_X86_REG_RSP

from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_fetch import IndexFetchProbe
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL, VECTOR_CODE
from .audit_intel_mispredict_spill_exclusions import register_classes
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_relocation_serialization import vtable_class
from .audit_intel_split_function_order import COOKIE, RANGES as COOKIE_RANGES
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, RETURN, VTABLE, map_ranges


PASS, TABLE, START, SCANNED = 0x34D0B0, 0x1EC7C38, 0x34EB20, 0x34EDCF
METHODS = {0x710: 0x3A2DF0, 0x718: 0x3A2E00, 0x4F0: 0x39F590, 0x4D0: 0x39F1B0}
ARENA, EXPR = 0x5E00000, 0x5E00800
ROW_SIZE, ROW_LAYOUT = 0x48, "2QI4xQI4xqI4xQHH"
RANGES = {
    "dispatch_peek_cmpxchg": (0x17663A, 0x176688),
    "collect_candidates": (START, SCANNED),
    "branch_on_candidate_count": (SCANNED, 0x34EDDC),
    "no_candidates_and_exit": (0x34FC4E, 0x34FC9B),
    "check_lock_prefix": (METHODS[0x710], 0x3A2DFA),
    "decode_compare_exchange_registers": (METHODS[0x718], 0x3A2E81),
    "decode_memory_operands": (METHODS[0x4F0], 0x39F6EA),
    "grow_candidate_vector": VECTOR_CODE["grow_operand_storage"],
    "check_stack_cookie": COOKIE_RANGES["check_stack_cookie"],
}
ACCUMULATORS = {8: 2, 16: 3, 32: 22, 64: 51}
CMPXCHG = {width: f"CMPXCHG{width}rm" for width in ACCUMULATORS}
NAMES = {"LOCK_PREFIX", "NOOP", "CFI_INSTRUCTION", "CMPXCHG64rr", "CMPXCHG32rr", *CMPXCHG.values()}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert vtable_class(image, TABLE) == ".?AVIBTPeekCmpxchg@bolt@llvm@@"
    assert rip_target(instructions[0x17663A], 1) == OPTIONS_GLOBAL
    assert rip_target(instructions[0x17666A], 1) == TABLE
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, entry in ((TABLE, 0x20, PASS), *((VTABLE, slot, entry) for slot, entry in METHODS.items())):
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (base + entry,)
    for site, mnemonic, operands in (
        (0x176648, "cmp", "dword ptr [rcx + 0x30], 0"), (0x176683, "call", "0x34d0b0"),
        (0x34EBD8, "call", "qword ptr [rax + 0x710]"), (0x34EC18, "call", "qword ptr [rax + 0x718]"),
        (0x34EC26, "test", "r15b, r15b"), (0x34EC46, "mov", "rax, qword ptr [r9 + 0x1d8]"),
        (0x34EC51, "cmp", "dl, 4"), (0x34EC56, "cmp", "dl, 8"),
        (0x34EC8F, "call", "qword ptr [rax + 0x4f0]"), (0x34EDAC, "inc", "dword ptr [rbp + 0x148]"),
        (0x34EDB2, "xor", "r15b, r15b"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, candidate_row_size=ROW_SIZE,
                fixtures=["function blocks and decoded x86 operands", "width bytes from original x86 register classes",
                          "runtime allocation and byte copying"])


class PeekCmpxchgCandidateProbe(IndexFetchProbe):
    heap_size = 0x20000
    max_allocation_size = 0x3000

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((COOKIE, COOKIE + 8),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        widths = bytearray(0x400)
        for _, _, _, width, registers in register_classes(image):
            for register in registers:
                widths[register] = width & 0xFF
        for bits, register in ACCUMULATORS.items():
            assert widths[register] == bits // 8
        self.machine.mem_write(ARENA, bytes(widths))
        self.put(BUILDER + 0x1D8, "Q", ARENA)
        self.put(EXPR, "B7x2Q", 2, 0, EXPR + 0x20)
        for slot, address in METHODS.items():
            self.put(VTABLE + slot, "Q", address)
        self.opcodes = {name: opcode for opcode in range(OPCODE_COUNT) if (name := self.opcode_name(opcode)) in NAMES}

    def scan(self, body):
        self.heap_cursor, self.allocations = self.heap_base, {}
        function, context, state = (self.reserve(size) for size in (0x420, 0x420, 0x58))
        self.put(function + 0xA0, "Q", context)
        self.put(context + 0x3E8, "Q", BUILDER)
        self.put(state, "Q", function)
        block_list = self.reserve(8 * len(body)) if body else 0
        self.put(function + 0x3E0, "Q2I", block_list, len(body), len(body))
        addresses, instructions = {}, {}
        for i, block in enumerate(body):
            record = self.reserve(0xC0)
            self.put(block_list + 8 * i, "Q", record)
            addresses[record] = i
            start = self.reserve(32 * len(block) + 16) if block else 0
            end = start + 32 * len(block)
            self.put(record, "3Q", start, end, end)
            for j, row in enumerate(block):
                address = start + 32 * j
                storage = self.reserve(16 * len(row.operands)) if row.operands else address + 32
                self.put_instruction(address, storage, self.opcodes[row.opcode], row.flags, row.location, row.operands)
                instructions[address] = i, j
        initial_allocations = self.allocations.copy()
        self.put(self.stack_pointer, "Q", RETURN)
        self.machine.reg_write(UC_X86_REG_RSP, self.stack_pointer)
        self.machine.reg_write(UC_X86_REG_RCX, state)
        stop = SCANNED if body else RETURN
        self.machine.ctl_flush_tb()
        self.machine.emu_start(START, stop, count=100_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == stop
        if not body:
            assert self.machine.reg_read(UC_X86_REG_RAX) == 0 and self.allocations == initial_allocations
            return (), 4
        frame = self.machine.reg_read(UC_X86_REG_RBP)
        start, count, capacity = self.get(frame + 0x140, "Q2I")
        growth = {start: ROW_SIZE * capacity} if capacity > 4 else {}
        assert capacity >= count and self.allocations == initial_allocations | growth
        assert (start == frame + 0x150) == (capacity == 4)
        actual = []
        for i in range(count):
            block, instruction, *fields = self.get(start + ROW_SIZE * i, ROW_LAYOUT)
            assert addresses[block] == instructions[instruction][0]
            actual.append((*instructions[instruction], *fields))
        if count == 0:
            self.machine.emu_start(SCANNED, RETURN, count=300)
            assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN and self.machine.reg_read(UC_X86_REG_RAX) == 0
        return tuple(actual), capacity


def inst(name, operands=()):
    return Instruction(name, 0, 0x1020, operands)


def compare_exchange(width, base, index, scale, displacement, segment, source):
    return inst(CMPXCHG[width], ((REGISTER, base), (IMMEDIATE, scale), (REGISTER, index), displacement,
                                 (REGISTER, segment), (REGISTER, source)))


def candidates(body):
    for b, block in enumerate(body):
        locked = False
        for i, row in enumerate(block):
            width = next((width for width, opcode in CMPXCHG.items() if row.opcode == opcode), 0)
            if locked and width in (32, 64):
                (_, base), (_, scale), (_, index), (kind, displacement), (_, segment), (_, source) = row.operands
                offset, expression = (displacement, 0) if kind == IMMEDIATE else (0, displacement)
                yield (b, i, base, scale, index, offset, segment, expression, ACCUMULATORS[width], source)
            locked = row.opcode == "LOCK_PREFIX"


def compare(image):
    probe = PeekCmpxchgCandidateProbe(image)
    lock, nop, cfi = inst("LOCK_PREFIX"), inst("NOOP"), inst("CFI_INSTRUCTION", ((IMMEDIATE, 0),))
    reg = inst("CMPXCHG64rr", ((REGISTER, 51), (REGISTER, 56)))
    sample = compare_exchange(64, 51, 0, 1, (IMMEDIATE, 12), 0, 56)
    bodies = [(), ((),), ((sample,),), ((lock,), (sample,)), ((lock, nop, sample),), ((lock, cfi, sample),),
              ((lock, reg, sample),), ((lock, lock, sample, sample),)]
    for width, indexed, symbolic, prefixed, segment in product(ACCUMULATORS, (False, True), (False, True),
                                                              (False, True), (0, 36)):
        displacement = (SYMBOL, EXPR) if symbolic else (IMMEDIATE, -20)
        row = compare_exchange(width, 51, 56 if indexed else 0, 4 if indexed else 1, displacement, segment, 57)
        body = (lock, row) if prefixed else (row,)
        bodies.append((body, (lock,)))
    bodies.extend(((lock, sample) * size,) for size in (4, 5, 12, 33))
    counts = dict(runs=0, candidates=0, width32=0, width64=0, symbolic=0, grown_buffers=0, empty_results=0)
    digest = hashlib.sha256()
    for body in bodies:
        expected = tuple(candidates(body))
        actual, capacity = probe.scan(body)
        assert actual == expected, (body, actual, expected)
        counts["runs"] += 1
        counts["candidates"] += len(actual)
        counts["grown_buffers"] += capacity > 4
        counts["empty_results"] += not actual
        digest.update(struct.pack("<2I", len(actual), capacity))
        for row in actual:
            counts["width32" if row[-2] == ACCUMULATORS[32] else "width64"] += 1
            counts["symbolic"] += bool(row[-3])
            digest.update(struct.pack("<" + ROW_LAYOUT, *row))
    return dict(**counts, candidates_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
