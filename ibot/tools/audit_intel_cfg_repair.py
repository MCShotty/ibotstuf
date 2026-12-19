"""Check normalization and duplicate-successor repair in the official Intel DLL."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import capstone
from capstone.x86 import X86_OP_IMM
import pefile

from audit_intel_pass_dispatch import (
    REFERENCE_SHA256, original_instruction_check, read_rva, rip_target,
)


RANGES = {
    "normalizer_entry": (0x330050, 0x33012C),
    "worker_callback": (0x332680, 0x332689),
    "worker": (0x32FE80, 0x330043),
    "successor_replacement": (0x2C4800, 0x2C48E6),
    "repair_duplicate_gate": (0x2A7377, 0x2A7476),
    "collapse_duplicate_successors": (0x2C4C30, 0x2C4D92),
}


def observe(path):
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    base = image.OPTIONAL_HEADER.ImageBase
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    indexed = {}
    evidence = {}
    for role, (start, end) in RANGES.items():
        code = read_rva(image, start, end - start)
        instructions = list(decoder.disasm(code, start))
        assert b"".join(bytes(i.bytes) for i in instructions) == code
        indexed.update((i.address, i) for i in instructions)
        evidence[role] = dict(
            start_rva=start, end_rva=end, sha256=hashlib.sha256(code).hexdigest(),
            instructions=original_instruction_check(path, base, instructions),
        )

    def expect(address, mnemonic, operands=None):
        i = indexed[address]
        assert i.mnemonic == mnemonic, (address, i.mnemonic)
        if operands is not None:
            assert i.op_str == operands, (address, i.op_str)
        return i

    def branch(address, mnemonic, destination):
        operand = expect(address, mnemonic).operands[0]
        assert operand.type == X86_OP_IMM and operand.imm == destination

    callback_table = rip_target(expect(0x3300CA, "lea"), 1)
    callback, = struct.unpack("<Q", read_rva(image, callback_table + 16, 8))
    assert callback - base == 0x332680
    branch(0x332684, "jmp", 0x32FE80)

    expect(0x32FED3, "mov", "rax, qword ptr [rsi + 8]")
    expect(0x32FED7, "cmp", "qword ptr [rsi], rax")
    branch(0x32FEDA, "jne", 0x32FF92)
    branch(0x32FF4F, "call", 0x2C4300)
    expect(0x32FF5A, "mov", "rdx, qword ptr [rax + 8]")
    expect(0x32FF5E, "mov", "r9, qword ptr [rax]")
    expect(0x32FF61, "mov", "qword ptr [rsp + 0x20], rdx")
    branch(0x32FF69, "call", 0x2C4800)
    expect(0x32FF6E, "mov", "r13d, 1")
    expect(0x2C489A, "mov", "qword ptr [rdx], rbp")
    expect(0x2C489D, "mov", "qword ptr [rdx + 8], rax")

    expect(0x32FFF0, "cmp", "dword ptr [rsi + 0x30], 2")
    expect(0x32FFFD, "cmp", "qword ptr [rcx + 8], rax")
    expect(0x330003, "inc", "r12")
    expect(0x33000F, "test", "r12, r12")
    branch(0x330012, "jne", 0x330019)
    expect(0x330014, "test", "r13, r13")
    branch(0x330017, "je", 0x330021)
    branch(0x33001C, "call", 0x2A71B0)

    branch(0x2A739A, "jne", 0x2A7476)
    branch(0x2A73A8, "call", 0x30EE10)
    branch(0x2A73AF, "je", 0x2A7457)
    log_rva = rip_target(expect(0x2A73E7, "lea"), 1)
    message = read_rva(image, log_rva, 0x38)
    assert message == b"IBOT-INFO: unable to remove redundant dynamic branch in "
    branch(0x2A745F, "call", 0x2C4C30)

    expect(0x2C4CE1, "xor", "edi, edi")
    expect(0x2C4CE7, "mov", "dword ptr [rbx + 0x30], edi")
    expect(0x2C4D1F, "inc", "dword ptr [rbx + 0x30]")
    sentinel = expect(0x2C4D18, "mov").operands[1].imm
    unknown = sentinel & ((1 << 64) - 1)
    assert unknown == 0xFFFFFFFFFFFFFFFF
    expect(0x2C4D22, "cmp", "rdx, rcx")
    branch(0x2C4D25, "je", 0x2C4D35)
    expect(0x2C4D2C, "cmp", "rax, rcx")
    branch(0x2C4D2F, "je", 0x2C4D35)
    expect(0x2C4D31, "lea", "rcx, [rax + rdx]")
    expect(0x2C4D3F, "mov", "qword ptr [rsp + 0x20], rcx")
    expect(0x2C4D44, "mov", "qword ptr [rsp + 0x28], rdi")

    return dict(
        sha256=digest, ranges=evidence,
        normalizer=dict(
            callback_vtable_rva=callback_table,
            instruction_vector_emptiness_check_rva=0x32FED7,
            preserves_forwarded_profile_pair=True,
            duplicates_branch_repair_call_rva=0x33001C,
        ),
        repair=dict(
            dynamic_guard_rva=0x2A73A8, dynamic_branch_log=message.decode("ascii"),
            ordinary_collapse_rva=0x2C4C30, unknown_count=unknown,
            known_count_addition_bits=64, merged_miss=0,
        ),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(observe(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
