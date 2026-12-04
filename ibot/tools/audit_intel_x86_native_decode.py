"""Replay Intel's XED initialization, instruction decoding, and operand conversion."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import capstone
import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import UC_X86_REG_GS_BASE, UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_static_image_emission import align


INITIALIZE, INIT_INSTRUCTION, DECODE, CONVERT = 0x26A330, 0x26A420, 0x26A620, 0x12ADC0
NEW, DELETE = 0x3BA2AC, 0x3BA304
INPUT, STATE, STACK, RETURN, TLS, HEAP = (0x5600000 + delta for delta in (0, 0x2000, 0x4000, 0x16000, 0x17000, 0x19000))
ARENA_SIZE = 0x10000
MODE = 0x800000001
RANGES = {
    "initialize_decoder_tables": (INITIALIZE, 0x26A367),
    "initialize_xed_instruction": (INIT_INSTRUCTION, 0x26A44C),
    "decode_xed_instruction": (DECODE, 0x26A64F),
    "assign_decoded_instruction_fields": (CONVERT, 0x12AEE7),
    "decode_function_scan_call_chain": (0x1AB503, 0x1AB55F),
    "initialize_xed_before_disassembly": (0x5F509, 0x5F522),
}
REG64 = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", *(f"r{i}" for i in range(8, 16)))
REG32 = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", *(f"r{i}d" for i in range(8, 16)))
SEGMENTS = ("es", "cs", "ss", "ds", "fs", "gs")


class MemoryAddress(NamedTuple):
    segment: str | None
    base: str | None
    index: str | None
    scale: int
    displacement: int


class Instruction(NamedTuple):
    address: int
    size: int
    kind: int
    opcode: int
    target: int | None
    operands: tuple[tuple[int, int | MemoryAddress | None, int | None], ...]


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x26A334], 0) == 0x215B010
    for site, operands in ((0x5F51D, hex(INITIALIZE)), (0x1AB51F, hex(INIT_INSTRUCTION)),
                           (0x1AB540, hex(DECODE)), (0x1AB557, hex(CONVERT)),
                           (0x12AE2B, "dword ptr [rsi + 0x60], eax"), (0x12AE4C, "dword ptr [rsi + 0x90], eax")):
        assert instructions[site].op_str == operands, hex(site)
    return ranges


class NativeX86Decoder:
    model_cpp_allocations = True

    def __init__(self, image):
        self.vm = Uc(UC_ARCH_X86, UC_MODE_64)
        self.base = image.OPTIONAL_HEADER.ImageBase
        self.vm.mem_map(self.base, image.OPTIONAL_HEADER.SizeOfImage, UC_PROT_READ)
        for section in image.sections:
            address = self.base + section.VirtualAddress
            data = section.get_data()
            if data:
                self.vm.mem_write(address, data)
            protection = UC_PROT_READ
            if section.Characteristics & 0x20000000:
                protection |= UC_PROT_EXEC
            if section.Characteristics & 0x80000000:
                protection |= UC_PROT_WRITE
            self.vm.mem_protect(address, align(max(len(data), section.Misc_VirtualSize), 0x1000), protection)
        for address, length in ((INPUT, 0x2000), (STATE, 0x1000), (STACK, 0x12000), (TLS, 0x1000), (HEAP, ARENA_SIZE)):
            self.vm.mem_map(address, length, UC_PROT_READ | UC_PROT_WRITE)
        self.vm.mem_map(RETURN, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.vm.reg_write(UC_X86_REG_GS_BASE, TLS)
        self.put(TLS + 0x10, "Q", STACK)
        self.put(STATE + 0x100, "Q", MODE)
        if self.model_cpp_allocations:
            for rva, callback in ((NEW, self.allocate), (DELETE, self.release)):
                address = self.base + rva
                self.vm.mem_write(address, b"\xc3")
                self.vm.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        self.cursor, self.allocations = HEAP, set()
        self.call(INITIALIZE)
        assert self.get(self.base + 0x215B010, "I") == (0,)

    def put(self, address, fmt, *values):
        self.vm.mem_write(address, struct.pack("<" + fmt, *values))

    def get(self, address, fmt):
        layout = struct.Struct("<" + fmt)
        return layout.unpack(self.vm.mem_read(address, layout.size))

    def allocate(self, uc, address, size, data):
        length = uc.reg_read(UC_X86_REG_RCX)
        uc.reg_write(UC_X86_REG_RAX, self.reserve(length))

    def reserve(self, length):
        assert 0 < length < 0x1000 and self.cursor + length < HEAP + ARENA_SIZE
        pointer = self.cursor
        self.cursor = align(pointer + length, 16)
        self.allocations.add(pointer)
        self.vm.mem_write(pointer, bytes(length))
        return pointer

    def release(self, uc, address, size, data):
        pointer = uc.reg_read(UC_X86_REG_RCX)
        if pointer:
            self.allocations.remove(pointer)

    def call(self, rva, *args):
        stack = STACK + 0x10008
        self.put(stack, "Q", RETURN)
        self.vm.reg_write(UC_X86_REG_RSP, stack)
        for reg, value in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8), args):
            self.vm.reg_write(reg, value)
        self.vm.emu_start(self.base + rva, RETURN, count=1_000_000)
        assert self.vm.reg_read(UC_X86_REG_RIP) == RETURN, hex(rva)
        return self.vm.reg_read(UC_X86_REG_RAX)

    def load(self, body):
        assert 0 < len(body) <= 0x2000
        self.vm.mem_write(INPUT, body)

    def address_register(self, pointer):
        if not pointer:
            return None
        assert self.get(pointer + 8, "I") == (2,)
        register, width, lanes = self.get(pointer + 0x10, "IIH")
        assert width == 64 and lanes in (0xF, 0xFF)
        if register == 126:
            return "rip" if lanes == 0xFF else "eip"
        assert register < len(REG64)
        return (REG64 if lanes == 0xFF else REG32)[register]

    def memory_address(self, pointer):
        segment, base, index, scale, displacement = self.get(pointer + 0x10, "3QIi")
        if segment:
            tag, segment_index = self.get(segment + 8, "I8xI")
            assert tag == 3 and segment_index < len(SEGMENTS)
            segment = SEGMENTS[segment_index]
        return MemoryAddress(segment or None, self.address_register(base), self.address_register(index), scale, displacement)

    def decode(self, offset, available, origin, *, include_memory=False):
        assert 0 <= offset < 0x2000 and 0 <= available <= 0x2000 - offset
        self.cursor, self.allocations = HEAP, set()
        source = INPUT + offset
        self.call(INIT_INSTRUCTION, STATE, STATE + 0x100)
        status = self.call(DECODE, STATE, source, min(available, 15)) & 0xFFFFFFFF
        if status:
            return status, None
        result = self.call(CONVERT, STATE, source, 1)
        assert result in self.allocations and self.get(result + 0x50, "Q") == (source,)
        length, = self.get(result + 0x60, "I")
        kind, _, opcode = self.get(result + 0x88, "3I")
        assert 1 <= length <= min(available, 15)
        destination = self.get(result + 0x48, "Q")[0] - INPUT + origin if kind in (2, 3, 6) else None
        begin, end, capacity = self.get(result + 0x98, "3Q")
        assert begin <= end <= capacity and (end - begin) % 8 == 0
        operands = []
        for pointer in range(begin, end, 8):
            operand, = self.get(pointer, "Q")
            tag, = self.get(operand + 8, "I")
            if tag == 1:
                value, width = self.get(operand + 0x10, "qI")
            elif tag == 2:
                value, width, lanes = self.get(operand + 0x10, "IIH")
                if width == 64 and (value < len(REG64) or value == 126):
                    width = 8 * lanes.bit_count()
            elif tag == 4 and opcode in (1058, 1081, 1363):
                value, capacity, mask = self.get(operand + 0x10, "IIQ")
                assert capacity == 512
                lanes, = self.get(mask + 0x10, "Q")
                width = 8 * lanes.bit_count()
            elif tag == 6 and (include_memory or (kind in (4, 12) and opcode in (79, 386))):
                value, width = self.memory_address(operand), self.get(operand + 0x4C, "I")[0]
            else:
                value, width = None, None
            operands.append((tag, value, width))
        return 0, Instruction(origin + offset, length, kind, opcode, destination, tuple(operands))


def compare(probe):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, examples, digest = Counter(), [], hashlib.sha256()
    fixtures = (("90", "nop"), ("660f1f440000", "nop"), ("c3", "ret"), ("e8f0ffffff", "call"),
                ("75fb", "jne"), ("7401", "je"), ("0f8530010000", "jne"), ("ebfe", "jmp"), ("e9fcffffff", "jmp"),
                ("4889c1", "mov"), ("4889c8", "mov"), ("4c89d1", "mov"), ("4d89f8", "mov"))
    for (encoded, mnemonic), origin in product(fixtures, (0x1000, 0x140001000, 0x7F000001000)):
        payload = bytes.fromhex(encoded)
        probe.load(payload)
        status, row = probe.decode(0, len(payload), origin)
        assert not status and row is not None
        inst, = decoder.disasm(payload, origin)
        assert (row.address, row.size, inst.mnemonic) == (origin, len(payload), mnemonic)
        if mnemonic in ("call", "jne", "je", "jmp"):
            assert row.kind == (6 if mnemonic == "call" else 2 if mnemonic == "jmp" else 3)
            assert row.target == int(inst.op_str, 16) == origin + row.size + row.operands[0][1]
        if mnemonic == "mov":
            regs = tuple(REG64[index] for tag, index, width in row.operands if tag == 2 and width == 64)
            assert ", ".join(regs) == inst.op_str, (encoded, row.operands, regs, inst.op_str)
        totals.update(instructions=1, direct_targets=row.target is not None, explicit_operands=len(row.operands))
        digest.update(repr(row).encode("ascii"))
        if origin == 0x140001000:
            examples.append(dict(bytes=encoded, mnemonic=mnemonic, decoded=row))
    for source, destination, opcode in product(range(16), range(16), (0x89, 0x8B)):
        reg, rm = (source, destination) if opcode == 0x89 else (destination, source)
        rex = 0x48 | ((reg >> 3) << 2) | (rm >> 3)
        code = bytes((rex, opcode, 0xC0 | ((reg & 7) << 3) | (rm & 7)))
        probe.load(code)
        status, row = probe.decode(0, len(code), 0x140001000)
        assert status == 0 and row.size == 3 and row.kind == 0 and row.opcode == 499
        assert row.operands == ((2, destination, 64), (2, source, 64))
        totals["register_moves"] += 1
        digest.update(repr(row).encode("ascii"))
    for encoded in ("0f", "e8f0ff", "4889", "0f85300100"):
        raw = bytes.fromhex(encoded)
        probe.load(raw)
        status, row = probe.decode(0, len(raw), 0x1000)
        assert status == 1 and row is None, (encoded, status)
        totals["truncated_rejections"] += 1
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), examples=examples)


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
                  fixtures=["synthetic x86-64 instruction bytes", "native decoder tables initialized at the DLL preferred base",
                            "emulator memory allocation and Windows stack limit"], comparison=compare(NativeX86Decoder(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
