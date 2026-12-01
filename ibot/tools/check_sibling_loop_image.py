"""Run the sibling-loop PE entries on an AVX x86-64 host and check both vector pairs."""

import argparse
from collections import Counter
import ctypes
import hashlib
from itertools import product
import json
from pathlib import Path
import platform
import struct

from .check_profiled_scalar_image import MASK64, OPERANDS, compiled_pairs


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/sibling-loop-image.json"
VECTORS = (1, 2, 3, 4, 15)
INPUT_REGS = ("rcx", "rdx", "r8", "r9", "r10", "r11")
COUNTERS = ((1, 1), (2, 1), (1, 3), (7, 2), (2, 7))
ENTRIES = {"caller": "_entry", "callee": "_callee_entry", "secondary": "_secondary_entry"}


def wrappers(cases, entry):
    rows = [".text"]
    for i, case in enumerate(cases):
        for version in ("source", "output"):
            code = bytes.fromhex(case[version + "_text"])
            offset = case[version + ENTRIES[entry]]
            assert 0 <= offset < len(code)
            name = f"{version}_{i}"
            rows.extend((".balign 16", f".Ltext_{name}:", ".byte " + ",".join(map(hex, code)),
                         f".globl {name}", f".type {name},@function", f"{name}:",
                         "pushq %r12", "movq %rsi,%r12", "subq $48,%rsp", "stmxcsr 32(%rsp)",
                         "movq %rsp,40(%rsp)", "ldmxcsr 208(%rdi)"))
            for n, reg in enumerate(VECTORS):
                rows.append(f"vmovdqu {32*n}(%rdi),%ymm{reg}")
            for n, reg in enumerate(INPUT_REGS):
                rows.append(f"movq {160+8*n}(%rdi),%{reg}")
            rows.extend(("movq %rcx,%rax", "cmpq %r9,%r8", f"call .Ltext_{name}+{offset}",
                         "pushfq", "popq 224(%r12)"))
            for n, reg in enumerate(VECTORS):
                rows.append(f"vmovdqu %ymm{reg},{32*n}(%r12)")
            for n, reg in enumerate(("rax", *INPUT_REGS)):
                rows.append(f"movq %{reg},{160+8*n}(%r12)")
            rows.extend(("movq %rsp,%rax", "subq 40(%rsp),%rax", "movq %rax,216(%r12)",
                         "andq $0x8d5,224(%r12)", "stmxcsr 232(%r12)", "ldmxcsr 32(%rsp)",
                         "addq $48,%rsp", "popq %r12", "vzeroupper", "ret"))
    rows.append('.section .note.GNU-stack,"",@progbits')
    return compiled_pairs("\n".join(rows) + "\n", len(cases))


def signed32(word):
    return ctypes.c_int32(word).value


def round_to_single(value, mode):
    """Exact integer rounding to binary32 under the four MXCSR rounding modes."""
    magnitude = abs(value)
    spacing = 1 << max(0, magnitude.bit_length() - 24)
    quotient, remainder = divmod(magnitude, spacing)
    if remainder:
        nearest_up = 2 * remainder > spacing or (2 * remainder == spacing and quotient & 1)
        if (mode == 0 and nearest_up) or (mode == 1 and value < 0) or (mode == 2 and value > 0):
            quotient += 1
    rounded = quotient * spacing * (-1 if value < 0 else 1)
    return rounded, bool(remainder)


def subtract_flags(left, right):
    difference = (left - right) & MASK64
    sign = 1 << 63
    return (int(left < right) | int((difference & 255).bit_count() % 2 == 0) << 2
            | ((left ^ right ^ difference) & 16) | int(difference == 0) << 6 | int(bool(difference & sign)) << 7
            | int(bool((left ^ right) & (left ^ difference) & sign)) << 11)


def inputs(case, entry, ints, equal, counts, rounding, sticky, seed):
    rcx, rdx = ints
    first, second = counts
    r8 = 0xDEADBEEF12345678 ^ seed
    r9 = r8 ^ int(not equal)
    mxcsr = 0x1F80 | rounding << 13 | sticky
    a = bytearray((37 * n + 19 * seed + 11) & 255 for n in range(160))
    scalar = (-3.0, 0.5)[seed]
    a[:4] = struct.pack("<f", scalar)
    initial = bytes(a) + struct.pack("<6QI", rcx, rdx, r8, r9, first, second, mxcsr)
    taken = equal if case["condition"] == 4 else not equal
    result = rcx if taken or entry == "secondary" else rdx
    if entry == "caller":
        for value, dest, square, upper in ((rcx, 0, 32, 32), (rdx, 96, 64, 96 if case["second_self_merge"] else 64)):
            low, inexact = round_to_single(signed32(value), rounding)
            squared, square_inexact = round_to_single(low * low, rounding)
            lanes = a[upper + 4:upper + 16] + bytes(16)
            a[dest:dest + 32] = struct.pack("<f", low) + lanes
            a[square:square + 32] = struct.pack("<f", squared) + lanes
            if inexact or square_inexact:
                mxcsr |= 0x20
        first = second = 0
        flags = subtract_flags(1, 1)
    else:
        a[32:64] = struct.pack("<f", scalar ** 2) + a[4:16] + bytes(16)
        flags = subtract_flags(r8, r9)
    expected = bytes(a) + struct.pack("<9QI", result, rcx, rdx, r8, r9, first, second, 0, flags, mxcsr)
    return initial, expected


def execute(fn, initial):
    result = ctypes.create_string_buffer(236)
    fn(initial, result)
    return result.raw


def exercise(cases):
    matches = Counter()
    for entry in ENTRIES:
        with wrappers(cases, entry) as pairs:
            for i, (case, (source, translated)) in enumerate(zip(cases, pairs, strict=True)):
                for args in product(OPERANDS, (False, True), COUNTERS, range(4), (0, 0x21), range(2)):
                    initial, expected = inputs(case, entry, *args)
                    a, b = execute(source, initial), execute(translated, initial)
                    assert a == b == expected, (i, entry, args, a.hex(), b.hex(), expected.hex())
                    matches[entry] += 1
    return dict(matches)


def recovery_controls(cases):
    base = next(case for case in cases if case["rewritten"] == 2)
    changes = []
    for offset, operands, encoding in base["restores"]:
        buffer = bytearray.fromhex(base["output_text"])
        assert bytes(buffer[offset:offset + 4]).hex() == encoding
        buffer[offset:offset + 4] = bytes.fromhex("0f1f4000")
        changes.append(dict(base, output_text=buffer.hex(), removed=operands))
    assert len(changes) == 2
    totals = Counter()
    for entry in ENTRIES:
        with wrappers(changes, entry) as pairs:
            for case, (source, altered) in zip(changes, pairs, strict=True):
                for seed in (0, 1):
                    args = ((3, MASK64 - 6), bool(seed), (2, 3), 0, 0, seed)
                    initial, expected = inputs(case, entry, *args)
                    original = execute(source, initial)
                    assert original == expected
                    damaged = bytearray(expected)
                    if entry == "caller":
                        vector_offsets = (0, 32) if case["removed"].startswith("xmm1,") else (64, 96)
                        for offset in vector_offsets:
                            assert damaged[offset + 4:offset + 16] != initial[132:144]
                            damaged[offset + 4:offset + 16] = initial[132:144]
                        totals["detected_damaged_pairs"] += 1
                    else:
                        totals["entries_bypassing_both_edits"] += 1
                    assert execute(altered, initial) == damaged
    return dict(totals)


def check(receipt):
    if platform.machine() != "x86_64" or platform.system() != "Linux" or " avx " not in Path("/proc/cpuinfo").read_text():
        raise RuntimeError("The host replay requires Linux x86-64 with AVX")
    cases = json.loads(receipt.read_bytes())["cases"]
    matches = exercise(cases)
    return dict(input_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest(), images=len(cases), executions=matches,
                total=sum(matches.values()), independent_counters=COUNTERS, rounding_modes=4, recovery_controls=recovery_controls(cases),
                compared=["all 256 bits of YMM1, YMM2, YMM3, YMM4 and YMM15", "RAX, RCX, RDX, R8, R9, R10 and R11",
                          "return stack depth, six arithmetic flags and full MXCSR including sticky flags"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, default=RECEIPT)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(check(args.receipt), indent=2) + "\n")
