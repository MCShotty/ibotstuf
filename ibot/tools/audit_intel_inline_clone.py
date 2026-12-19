"""Audit the official Intel inliner's clone results and profile updates."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_ARCH_X86, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RBX,
    UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP,
    UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_pass_dispatch import (
    REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target,
)


RANGES = {
    "cascade_initializer": (0x21201B, 0x2120DB),
    "option_name_store": (0x3120C2, 0x3120C9),
    "clone_entry_and_continuation": (0x3662D0, 0x366457),
    "successor_lookup": (0x2C42C0, 0x2C42FF),
    "record_callsite_count": (0x3664D0, 0x3664F6),
    "clone_other_blocks": (0x366570, 0x366767),
    "record_first_blocks": (0x35FA10, 0x35FB1B),
    "append_other_blocks": (0x2F6C40, 0x2F6C86),
    "advance_clone_cursor": (0x366BD5, 0x366C02),
    "clone_return": (0x366F6C, 0x3670BA),
    "callsite_count_gate": (0x3673E6, 0x36740B),
    "load_clone_result": (0x367541, 0x367561),
    "caller_after_clone": (0x367703, 0x367780),
    "subtract_callee_count": (0x2A14A0, 0x2A1595),
    "scale_block_profile": (0x2C5070, 0x2C5205),
}


def verify_flow(indexed, image):
    def expect(address, mnemonic, operands):
        insn = indexed[address]
        assert (insn.mnemonic, insn.op_str) == (mnemonic, operands), (hex(address), insn)
        return insn

    def transfers(address, mnemonic, target):
        expect(address, mnemonic, f"{target:#x}")

    name_rva = rip_target(expect(0x212068, "lea", "rax, [rip + 0x1d3cca9]"), 1)
    assert read_rva(image, name_rva, 15) == b"inline-cascade\0"
    transfers(0x212074, "call", 0x312030)
    expect(0x3120C5, "movups", "xmmword ptr [rbx + 0x10], xmm0")
    default = expect(0x2120A8, "mov", "byte ptr [rip + 0x1ff6e01], 1")
    assert rip_target(default, 0) == rip_target(
        expect(0x367546, "cmp", "byte ptr [rip + 0x1ea1963], 0"), 0,
    ) == 0x2208EB0

    expect(0x366377, "cmp", "dword ptr [rdx + 0x20], 0")
    transfers(0x36637B, "je", 0x3663A9)
    transfers(0x366388, "call", 0x2C52A0)
    transfers(0x3663B1, "call", 0x35FA10)
    expect(0x3663B9, "cmp", "dword ptr [r12 + 0x3e8], 1")
    transfers(0x3663C7, "jbe", 0x36641F)
    expect(0x3663C9, "lea", "rdx, [rbx + 0x20]")
    expect(0x3663D0, "cmp", "rdx, qword ptr [rdi + 8]")
    transfers(0x3663D4, "je", 0x3663FA)
    transfers(0x3663D6, "call", 0x2C52A0)
    transfers(0x3663F0, "call", 0x35FA10)
    expect(0x3663FA, "xor", "edx, edx")
    transfers(0x3663FC, "call", 0x2C42C0)
    expect(0x2C42C8, "cmp", "dword ptr [rcx + 0x30], 1")
    expect(0x2C42E9, "cmp", "qword ptr [rcx + 0x70], r8")
    expect(0x366404, "mov", "qword ptr [rsp + 0x68], rax")
    expect(0x366570, "mov", "rcx, qword ptr [r12 + 0x3e0]")
    expect(0x366580, "lea", "rdi, [rcx + 8]")
    transfers(0x3666DD, "call", 0x2F6C40)
    expect(0x35FB00, "mov", "qword ptr [rcx + rdx*8], rsi")
    expect(0x2F6C74, "mov", "qword ptr [rax + rcx*8], rdi")

    expect(0x3664D0, "mov", "rax, qword ptr [rsi + 0x98]")
    expect(0x3664F1, "mov", "qword ptr [rsp + 0x78], rcx")
    expect(0x366BFE, "add", "rbx, 0x20")
    expect(0x366F7D, "mov", "qword ptr [rdi + 0x98], rax")
    expect(0x3673F5, "cmp", "rcx, -1")
    transfers(0x367405, "je", 0x36776E)
    expect(0x36754D, "mov", "rsi, qword ptr [rax]")
    expect(0x367550, "mov", "r14, qword ptr [rax + 8]")
    expect(0x367716, "mov", "rax, qword ptr [rsi + 0x98]")
    expect(0x367733, "add", "qword ptr [r15 + 0x100], rdx")
    transfers(0x36773A, "call", 0x2A14A0)
    transfers(0x36776C, "jmp", 0x367776)
    expect(0x367776, "cmp", "r14, qword ptr [rsi + 8]")
    expect(0x2A14E3, "cmovb", "rdi, r8")
    transfers(0x2A1566, "call", 0x2C5070)
    expect(0x2A1574, "sub", "qword ptr [rbp + 0x1a8], rdi")


DATA = 0x1000000
FUNCTION = DATA + 0x800
BLOCK = DATA + 0x400
CONTINUATION = DATA + 0x600
OTHER = DATA + 0x700
BLOCK_LIST = DATA + 0x100
EDGE_WORDS = DATA + 0x200
PAIR = DATA + 0x300
RBP = DATA + 0x2400
RSP = DATA + 0x2808
RETURN = 0x2A1FF0


def emulate_results(image):
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    machine.mem_map(DATA, 0x3000, UC_PROT_READ | UC_PROT_WRITE)
    for page, size, role in (
        (0x366000, 0x2000, "clone_return"),
        (0x2A1000, 0x1000, "subtract_callee_count"),
        (0x2C4000, 0x1000, "successor_lookup"),
        (0x2C5000, 0x1000, "scale_block_profile"),
    ):
        machine.mem_map(page, size)
        start, end = RANGES[role]
        machine.mem_write(start, read_rva(image, start, end - start))
        machine.mem_protect(page, size, UC_PROT_READ | UC_PROT_EXEC)
    machine.mem_map(0x1754000, 0x1000)
    machine.mem_write(0x1754140, read_rva(image, 0x1754140, 16))
    machine.mem_protect(0x1754000, 0x1000, UC_PROT_READ)

    def put(address, fmt, *values):
        machine.mem_write(address, struct.pack("<" + fmt, *values))

    def get(address, fmt):
        fmt = "<" + fmt
        return struct.unpack(fmt, machine.mem_read(address, struct.calcsize(fmt)))

    def run(start, stop, registers):
        machine.reg_write(UC_X86_REG_RSP, RSP)
        for reg, value in registers:
            machine.reg_write(reg, value)
        machine.emu_start(start, stop, count=512)
        assert machine.reg_read(UC_X86_REG_RIP) == stop

    cursor_cases = {}
    for mode, continuation, callee_blocks, stop, expected in (
        ("continuation", CONTINUATION, 2, 0x366FA8, (CONTINUATION, 0x1100)),
        ("single_block_suffix", 0, 1, 0x367014, (BLOCK, 0x1040)),
        ("multiblock_without_continuation", 0, 2, 0x36704F, (BLOCK, 0x1080)),
    ):
        put(CONTINUATION, "Q", 0x1100)
        put(BLOCK, "QQ", 0x1000, 0x1080)
        put(FUNCTION + 0x3E8, "I", callee_blocks)
        put(RSP + 0x68, "Q", continuation)
        put(RBP + 0xE8, "Q", PAIR)
        put(PAIR, "QQ", 0, 0)
        run(0x366F89, stop, [
            (UC_X86_REG_RBP, RBP), (UC_X86_REG_RDI, BLOCK),
            (UC_X86_REG_R12, FUNCTION), (UC_X86_REG_RBX, 0x1040),
        ])
        result = get(PAIR, "QQ")
        assert result == expected, mode
        cursor_cases[mode] = dict(stop_rva=stop, block=result[0], instruction=result[1])

    successor_cases = {}
    for mode, successors, label, expected in (
        ("sole_successor", (CONTINUATION,), 42, CONTINUATION),
        ("matching_successor", (OTHER, CONTINUATION), 0, CONTINUATION),
        ("no_match", (OTHER, CONTINUATION), 42, 0),
        ("no_successors", (), 0, 0),
    ):
        if successors:
            put(BLOCK_LIST, f"{len(successors)}Q", *successors)
        put(BLOCK + 0x28, "QI", BLOCK_LIST, len(successors))
        put(OTHER + 0x70, "Q", 17)
        put(CONTINUATION + 0x70, "Q", label)
        put(RSP, "Q", RETURN)
        run(0x2C42C0, RETURN, [(UC_X86_REG_RCX, BLOCK), (UC_X86_REG_RDX, 0)])
        result = machine.reg_read(UC_X86_REG_RAX)
        assert result == expected, (mode, result)
        successor_cases[mode] = result

    profile_cases = []
    high = 1 << 63
    for entry, requested, block_count, count, miss, expected in (
        (10, 4, 8, 7, 11, (6, 4, 4, 6)),
        (5, 9, 8, UNKNOWN_COUNT, 7, (0, 0, UNKNOWN_COUNT, 0)),
        (5, 2, UNKNOWN_COUNT, 7, UNKNOWN_COUNT, (3, 0, 4, UNKNOWN_COUNT)),
        (0, 3, 8, 7, 11, (0, 8, 7, 11)),
        (UNKNOWN_COUNT, 3, 8, 7, 11, (UNKNOWN_COUNT, 8, 7, 11)),
        (5, 0, 8, 7, 11, (5, 8, 7, 11)),
        (high, high // 2, high, high, high, (high // 2,) * 4),
    ):
        put(FUNCTION + 0x1A8, "Q", entry)
        put(FUNCTION + 0x3E0, "QI", BLOCK_LIST, 1)
        put(BLOCK_LIST, "Q", BLOCK)
        put(BLOCK + 0x98, "Q", block_count)
        put(BLOCK + 0x38, "QI", EDGE_WORDS, 1)
        put(EDGE_WORDS, "QQ", count, miss)
        put(RSP, "Q", RETURN)
        run(0x2A14A0, RETURN, [(UC_X86_REG_RCX, FUNCTION), (UC_X86_REG_RDX, requested)])
        result = (*get(FUNCTION + 0x1A8, "Q"), *get(BLOCK + 0x98, "Q"), *get(EDGE_WORDS, "QQ"))
        assert result == expected, (entry, requested, result)
        profile_cases.append(dict(
            entry=entry, requested=requested, before=[block_count, count, miss],
            entry_after=result[0], after=result[1:],
        ))
    return dict(
        cursor_cases=cursor_cases, successor_cases=successor_cases,
        callee_profile_fields=["block_count", "edge_count", "edge_miss"],
        callee_profile_cases=profile_cases,
    )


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
    indexed, evidence = observe_instruction_ranges(args.dll, image, RANGES)
    verify_flow(indexed, image)
    result = dict(
        sha256=digest, ranges=evidence,
        cascade_option=dict(name="inline-cascade", value_rva=0x2208EB0, initializer_value=1),
        synthetic_results=emulate_results(image),
    )
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
