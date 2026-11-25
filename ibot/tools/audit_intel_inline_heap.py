"""Compare the offline inliner queue with isolated Intel DLL instruction spans."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_ARCH_X86, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R11, UC_X86_REG_R15,
    UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.inline_heap import InlineBlockHeap
from .audit_intel_pass_dispatch import (
    REFERENCE_SHA256, original_instruction_check, read_rva, rip_target,
)


HEAPIFY = (0x3690CA, 0x3691BB)
POP_ADJUST = (0x369610, 0x369719)
PUSH_SIFT = (0x3675C0, 0x367602)
RANGES = {
    "nop_wrapper": (0x331560, 0x331652),
    "nop_worker": (0x332790, 0x33289A),
    "nop_skip_callback": (0x3328C0, 0x3328C8),
    "scheduler_skip": (0x321030, 0x321066),
    "branch_repair_layout_call": (0x2A72BE, 0x2A72CD),
    "find_layout_neighbor": (0x2C37D5, 0x2C37FD),
    "per_function_inliner": (0x3670E0, 0x367824),
    "heapify": HEAPIFY,
    "pop_adjust": POP_ADJUST,
    "push_sift": PUSH_SIFT,
}


def observe_sites(path, image):
    base = image.OPTIONAL_HEADER.ImageBase
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    indexed = {}
    evidence = {}
    for role, (start, end) in RANGES.items():
        code = read_rva(image, start, end - start)
        instructions = list(decoder.disasm(code, start))
        assert b"".join(bytes(i.bytes) for i in instructions) == code, role
        indexed.update((i.address, i) for i in instructions)
        evidence[role] = dict(
            start_rva=start, end_rva=end, sha256=hashlib.sha256(code).hexdigest(),
            instructions=original_instruction_check(path, base, instructions),
        )

    def expect(address, mnemonic, operands=None):
        insn = indexed[address]
        assert insn.mnemonic == mnemonic, (hex(address), insn.mnemonic)
        if operands is not None:
            assert insn.op_str == operands, (hex(address), insn.op_str)
        return insn

    def call(address, target):
        expect(address, "call", f"{target:#x}")

    def callback(instruction):
        address = rip_target(expect(instruction, "lea"), 1)
        return struct.unpack("<Q", read_rva(image, address + 16, 8))[0] - base

    assert callback(0x33158E) == 0x332790
    assert callback(0x3315C6) == 0x3328C0
    call(0x33164D, 0x3208D0)
    expect(0x3328C0, "movzx", "eax, byte ptr [rdx + 0xfe]")
    expect(0x321044, "call", "qword ptr [rax + 0x10]")
    expect(0x321049, "jne", "0x321066")
    expect(0x321063, "call", "qword ptr [rax + 0x10]")
    expect(0x33279C, "mov", "rbx, qword ptr [rdx + 0x3e0]")
    expect(0x3327A6, "mov", "eax, dword ptr [rdx + 0x3e8]")
    expect(0x3327EA, "sar", "r14, 5")
    expect(0x332817, "call", "qword ptr [rax + 0xf8]")
    expect(0x33281F, "je", "0x332862")
    expect(0x33285A, "add", "qword ptr [rsi + 8], -0x20")
    expect(0x332862, "sub", "r14, 1")

    expect(0x2A72BE, "lea", "rcx, [r14 + 0x400]")
    call(0x2A72C8, 0x2C37C0)
    expect(0x2C37D5, "mov", "rcx, qword ptr [rcx + 0x10]")
    expect(0x2C37E0, "mov", "eax, dword ptr [rbx + 0x18]")
    expect(0x2C37FB, "je", "0x2c3846")
    expect(0x367112, "mov", "rdx, qword ptr [rdx + 0x410]")
    expect(0x367126, "mov", "eax, dword ptr [rdi + 0x418]")
    call(0x367142, 0x369010)
    expect(0x3671C0, "mov", "rsi, qword ptr [rcx]")
    call(0x3671FC, POP_ADJUST[0])
    expect(0x367214, "mov", "r14, qword ptr [rsi]")
    expect(0x36722F, "call", "qword ptr [rax + 0xe0]")
    expect(0x367772, "add", "r14, 0x20")
    call(0x367541, 0x3662D0)
    cascade_flag = rip_target(expect(0x367546, "cmp"), 0)
    expect(0x36755B, "je", "0x36761f")
    expect(0x367580, "mov", "rax, qword ptr [r15]")
    call(0x367596, 0xA0CC0)
    expect(0x367602, "add", "r15, 8")
    return evidence, cascade_flag


ARRAY = 0x1000000
VECTOR = ARRAY + 0x400
TAIL = ARRAY + 0x420
OBJECTS = ARRAY + 0x1000
STACK = ARRAY + 0x2808
RETURN = 0x369FF0
OBJECT_STRIDE = 0x100


class IntelHeap:
    """Run only the queue's three closed comparison and movement spans."""

    def __init__(self, image):
        self.machine = Uc(UC_ARCH_X86, UC_MODE_64)
        self.machine.mem_map(ARRAY, 0x3000, UC_PROT_READ | UC_PROT_WRITE)
        for page in (0x367000, 0x369000):
            self.machine.mem_map(page, 0x1000)
            for start, end in (HEAPIFY, POP_ADJUST, PUSH_SIFT):
                if page <= start < page + 0x1000:
                    self.machine.mem_write(start, read_rva(image, start, end - start))
            self.machine.mem_protect(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.size = 0

    def _write(self, address, *words):
        self.machine.mem_write(address, struct.pack(f"<{len(words)}Q", *words))

    def _run(self, start, stop, registers):
        for reg, value in registers:
            self.machine.reg_write(reg, value)
        self.machine.emu_start(start, stop, count=4096)
        assert self.machine.reg_read(UC_X86_REG_RIP) == stop, hex(start)

    def count(self, block, value):
        pointer = OBJECTS + OBJECT_STRIDE * block
        self._write(pointer + 0x98, UNKNOWN_COUNT if value is None else value)

    def seed(self, layout, counts):
        self.size = len(layout)
        for block, count in counts.items():
            self.count(block, count)
        self._write(ARRAY, *(OBJECTS + OBJECT_STRIDE * block for block in layout))
        end = ARRAY + self.size * 8
        self._write(VECTOR, ARRAY, end, end)
        self._run(*HEAPIFY, [(UC_X86_REG_R15, VECTOR)])

    def _pointers(self):
        return struct.unpack(f"<{self.size}Q", self.machine.mem_read(ARRAY, self.size * 8))

    def slots(self):
        return tuple((ptr - OBJECTS) // OBJECT_STRIDE for ptr in self._pointers())

    def pop(self):
        pointers = self._pointers()
        root = pointers[0]
        self.size -= 1
        if self.size:
            self._write(ARRAY + self.size * 8, root)
            self._write(TAIL, pointers[-1])
            self._write(STACK, RETURN)
            self._run(POP_ADJUST[0], RETURN, [
                (UC_X86_REG_RCX, ARRAY), (UC_X86_REG_RDX, 0),
                (UC_X86_REG_R8, self.size), (UC_X86_REG_R9, TAIL),
                (UC_X86_REG_RSP, STACK),
            ])
        return (root - OBJECTS) // OBJECT_STRIDE

    def push(self, block):
        pointer = OBJECTS + OBJECT_STRIDE * block
        self._write(ARRAY + self.size * 8, pointer)
        if self.size:
            self._run(*PUSH_SIFT, [
                (UC_X86_REG_R11, ARRAY), (UC_X86_REG_RSI, pointer),
                (UC_X86_REG_R9, self.size),
            ])
        self.size += 1


def compare_heap(image):
    original = IntelHeap(image)
    cases = dict(layouts=0, pops=0, pushes=0, live_count_updates=0)
    values = (UNKNOWN_COUNT, 0, 7, 1 << 63)
    for length in range(7):
        layout = tuple(reversed(range(length)))
        for words in product(values, repeat=length):
            counts = dict(zip(layout, words))
            model = InlineBlockHeap(layout, counts)
            original.seed(layout, counts)
            assert model.slots == original.slots(), (layout, words, "heapify")
            cases["layouts"] += 1

            def pop():
                assert model.pop() == original.pop(), (layout, words, "pop order")
                assert model.slots == original.slots(), (layout, words, "pop slots")
                cases["pops"] += 1

            if length:
                pop()
                # Update a queued block before inserting two more in caller order.
                if model.slots:
                    block = model.slots[-1]
                    counts[block] = None if counts[block] == 7 else 7
                    original.count(block, counts[block])
                    cases["live_count_updates"] += 1
                for block, value in ((length, words[0]), (length + 1, words[-1])):
                    counts[block] = value
                    original.count(block, value)
                    model.push(block)
                    original.push(block)
                    assert model.slots == original.slots(), (layout, words, "push slots")
                    cases["pushes"] += 1
            while model:
                pop()
    return cases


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
    ranges, cascade_flag = observe_sites(args.dll, image)
    result = dict(
        sha256=digest, ranges=ranges, cascade_flag_rva=cascade_flag,
        comparator=dict(count_offset=0x98, unknown_as_zero=UNKNOWN_COUNT,
                        bits=64, unsigned=True, equal_children="right"),
        synthetic_comparisons=compare_heap(image),
    )
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
