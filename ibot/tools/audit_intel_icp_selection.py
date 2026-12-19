"""Audit indirect-call promotion options and hot-site selection in Intel's DLL."""

import argparse
import hashlib
from itertools import permutations, product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_ARCH_X86, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RBP,
    UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP,
    UC_X86_REG_RSI, UC_X86_REG_RSP,
)

from .audit_intel_pass_dispatch import (
    REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target,
)


MODE = 0x2218E38
PERCENTAGE = 0x2207B30
PERCENT_DENOMINATOR = 0x1753EFC
RANGES = {
    "mode_enum": (0x21F2B4, 0x21F3FA),
    "mode_initializer": (0x21F4DD, 0x21F53B),
    "top_sites_initializer": (0x21117B, 0x2111C5),
    "read_mode": (0x359BAB, 0x359C18),
    "top_sites_prepass_gate": (0x359CE3, 0x359CF2),
    "scan_site": (0x359E38, 0x359F8F),
    "form_sort_range": (0x359FCF, 0x359FE8),
    "reverse_sort_adapter": (0x35FB80, 0x35FBB4),
    "sort_records": (0x362E20, 0x3630D5),
    "compute_site_budget": (0x359FE8, 0x35A049),
    "choose_and_mark_site": (0x35A050, 0x35A0C7),
    "check_site_marker": (0x3534A7, 0x3534E7),
    "read_call_site_choices": (0x35B432, 0x35B454),
}


def verify_sites(indexed, image):
    def expect(address, mnemonic, operands=None):
        instruction = indexed[address]
        assert instruction.mnemonic == mnemonic, (hex(address), instruction.mnemonic)
        if operands is not None:
            assert instruction.op_str == operands, (hex(address), instruction.op_str)
        return instruction

    def string(address, expected):
        text = expected.encode("ascii") + b"\0"
        assert read_rva(image, rip_target(expect(address, "lea"), 1), len(text)) == text

    string(0x21F307, "none")
    expect(0x21F2C4, "xor", "ebx, ebx")
    expect(0x21F33A, "mov", "dword ptr [rsp + 0x70], ebx")
    string(0x21F2F1, "calls")
    expect(0x21F360, "mov", "dword ptr [rbp - 0x68], 1")
    string(0x21F2DB, "jump-tables")
    expect(0x21F392, "mov", "dword ptr [rbp - 0x40], 2")
    string(0x21F2B8, "all")
    expect(0x21F3D1, "mov", "dword ptr [rsp + 0x40], 3")
    string(0x21F4F5, "indirect-call-promotion")
    expect(0x21F514, "call", "0x312030")
    default_mode = expect(0x21F534, "mov", "byte ptr [rip + 0x1ff98fd], 3")
    assert rip_target(default_mode, 0) == rip_target(expect(0x359BAB, "movzx"), 1) == MODE

    string(0x21117B, "icp-top-callsites")
    expect(0x211187, "call", "0x312030")
    default_percentage = expect(0x2111BB, "mov", "dword ptr [rip + 0x1ff696b], 0x63")
    assert rip_target(default_percentage, 0) == PERCENTAGE
    assert rip_target(expect(0x359CE3, "cmp"), 0) == PERCENTAGE
    expect(0x359CF0, "jne", "0x359d40")
    string(0x359E47, "CallProfile")
    expect(0x359E8E, "mov", "r8, qword ptr [rcx + 0xe0]")
    expect(0x359EB4, "mov", "rax, qword ptr [rcx + 0x5d8]")
    expect(0x359EC3, "jne", "0x359f7d")
    expect(0x359F08, "call", "0x352d50")
    expect(0x359F20, "add", "r15, qword ptr [rax + 0x28]")
    expect(0x359F24, "add", "rax, 0x48")
    expect(0x359F5F, "mov", "qword ptr [rdx + 0x10], r15")
    expect(0x359F63, "add", "qword ptr [rbp + 0x18], 0x18")
    expect(0x359FE3, "call", "0x35fb80")
    expect(0x35FBAF, "jmp", "0x362e20")
    expect(0x362F2F, "cmp", "r9, qword ptr [rbx - 8]")
    expect(0x362F3B, "cmp", "rdx, qword ptr [rbx - 0x10]")
    expect(0x362F47, "cmp", "r10, qword ptr [r14]")
    assert rip_target(expect(0x359FF9, "divss"), 1) == PERCENT_DENOMINATOR
    assert struct.unpack("<f", read_rva(image, PERCENT_DENOMINATOR, 4)) == (100.0,)
    expect(0x35A03B, "cvttss2si", "r14, xmm1")
    string(0x35A065, "DoICP")
    expect(0x35A0A3, "call", "0x3050d0")
    assert rip_target(expect(0x3534A7, "cmp"), 0) == PERCENTAGE
    expect(0x3534B2, "je", "0x3534e7")
    string(0x3534BB, "DoICP")
    expect(0x3534DC, "je", "0x35463f")
    expect(0x35B44F, "call", "0x3533a0")


DATA = 0x1000000
SLOTS = DATA + 0x100
RANGE = DATA + 0x500
NO_WORK = DATA + 0x600
CONTEXT = DATA + 0xC00
RBP = DATA + 0x2000
RSP = DATA + 0x2808
RETURN = 0x363FF0


def emulate_selection(image):
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    machine.mem_map(DATA, 0x3000, UC_PROT_READ | UC_PROT_WRITE)
    for page, size, roles in (
        (0x359000, 0x2000, ("read_mode", "scan_site", "compute_site_budget", "choose_and_mark_site")),
        (0x35F000, 0x1000, ("reverse_sort_adapter",)),
        (0x362000, 0x2000, ("sort_records",)),
    ):
        machine.mem_map(page, size)
        for role in roles:
            start, end = RANGES[role]
            machine.mem_write(start, read_rva(image, start, end - start))
        machine.mem_protect(page, size, UC_PROT_READ | UC_PROT_EXEC)
    for address in (MODE, PERCENTAGE, PERCENT_DENOMINATOR):
        machine.mem_map(address & ~0xFFF, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    machine.mem_write(PERCENT_DENOMINATOR, read_rva(image, PERCENT_DENOMINATOR, 4))

    def put(address, fmt, *values):
        machine.mem_write(address, struct.pack("<" + fmt, *values))

    def run(start, stop, registers=()):
        for reg, value in registers:
            machine.reg_write(reg, value)
        machine.emu_start(start, stop, count=4096)
        assert machine.reg_read(UC_X86_REG_RIP) == stop, hex(start)

    gates = {}
    for mode, calls, tables, stop in (
        (0, False, False, 0x359BD0), (1, True, False, 0x359CCF),
        (2, False, True, 0x359C18), (3, True, True, 0x359C18),
    ):
        put(MODE, "B", mode)
        put(RBP - 0x78, "BB", 0, 0)
        put(NO_WORK, "Q", 1)
        run(0x359BAB, stop, [
            (UC_X86_REG_RBP, RBP), (UC_X86_REG_RSP, RSP),
            (UC_X86_REG_RSI, 0), (UC_X86_REG_RDX, NO_WORK),
        ])
        assert tuple(machine.mem_read(RBP - 0x78, 2)) == (tables, calls)
        if mode == 0:
            assert machine.mem_read(NO_WORK, 8) == b"\0" * 8
            continue
        for call_profile, jump_table in product((0, 1), repeat=2):
            admitted = tables if jump_table else calls and bool(call_profile)
            run(0x359EC9, 0x359EF1 if admitted else 0x359F7D, [
                (UC_X86_REG_R15, call_profile), (UC_X86_REG_R12, jump_table),
            ])
            gates.setdefault(str(mode), []).append(dict(
                call_profile=bool(call_profile), jump_table=bool(jump_table), admitted=admitted,
            ))

    # The small-range insertion path is closed and uses all three record words.
    records = ((11, 21, 20), (12, 21, 20), (11, 23, 20), (14, 17, 1 << 63), (14, 11, 0), (11, 20, 100))
    expected_order = tuple(sorted(records, key=lambda row: (row[2], row[1], row[0]), reverse=True))
    permutations_checked = 0
    for order in permutations(records):
        data = b"".join(struct.pack("<QQQ", *row) for row in order)
        machine.mem_write(SLOTS, data)
        put(RANGE, "QQ", SLOTS + len(data), SLOTS)
        put(RSP, "Q", RETURN)
        run(0x35FB80, RETURN, [(UC_X86_REG_RCX, RANGE), (UC_X86_REG_RSP, RSP)])
        actual = tuple(struct.iter_unpack("<QQQ", machine.mem_read(SLOTS, len(data))))
        assert actual == expected_order, order
        permutations_checked += 1

    budgets = []
    for percentage, weights, budget, selected in (
        (99, (500, 200, 140, 100, 50, 10), 990, 5),
        (60, (50, 20, 20, 10), 60, 3),
        (99, (5, 4, 1), 9, 2),
        (100, (9, 7, 1), 17, 3),
        (99, (0, 0, 0), 0, 0),
    ):
        put(PERCENTAGE, "I", percentage)
        put(RBP + 0x10, "QQ", SLOTS, SLOTS + len(weights) * 24)
        for index, weight in enumerate(weights):
            put(SLOTS + index * 24, "QQQ", 0, index, weight)
        run(0x359FE8, 0x35A049, [
            (UC_X86_REG_RBP, RBP), (UC_X86_REG_RDI, sum(weights)), (UC_X86_REG_RSI, 0),
        ])
        assert machine.reg_read(UC_X86_REG_R14) == budget
        for index in range(min(selected + 1, len(weights))):
            # Stop before writing the annotation. Continue with live budget and last weight.
            run(0x35A050, 0x35A07E if index < selected else 0x35A0C3, [
                (UC_X86_REG_RSI, SLOTS + index * 24), (UC_X86_REG_RDI, CONTEXT),
            ])
        budgets.append(dict(percentage=percentage, weights=weights, budget=budget, selected=selected))

    return dict(mode_gates=gates, sort_permutations=permutations_checked,
                small_sort_order=expected_order, site_budgets=budgets)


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
    verify_sites(indexed, image)
    result = dict(
        sha256=digest, ranges=evidence,
        options={"indirect-call-promotion": "all", "icp-top-callsites": 99},
        synthetic_results=emulate_selection(image),
    )
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
