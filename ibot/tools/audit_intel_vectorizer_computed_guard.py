"""Replay loop vectorization behind a scalar branch on two locally computed values."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_branched_output import RETURNED, SOURCE, build
from .audit_intel_vectorizer_entry_guard import EntryGuard, execute
from .audit_intel_x86_emission import EmissionProbe


CONDITIONS = {2: "jb", 4: "je", 5: "jne", 12: "jl"}
LENGTHS = (0, 1, 7, 8, 9, 15, 16, 17, 32, 33)
PROFILE_BYPASSES = (4_000, 39_999)


def registers(bits):
    if bits == 32:
        return "R10D", "R11D", "R9D", "EDX"
    return "R10", "R11", "R9", "RDX"


class ComputedGuard(EntryGuard):
    branch_location = 0xf1

    def guard_rows(self):
        left, right, argument, length = registers(self.bits)
        return (
            self.row(f"MOV{self.bits}rr", 0xe2, left, argument),
            self.row(f"ADD{self.bits}rr", 0xe5, left, left, length),
            self.row(f"MOV{self.bits}rr", 0xe8, right, length),
            self.row(f"SUB{self.bits}rr", 0xeb, right, right, argument),
            self.row(f"CMP{self.bits}rr", 0xee, left, right),
        )


def operands(length, argument, bits):
    mask = (1 << bits) - 1
    return (length + argument) & mask, (length - argument) & mask


def compare(left, right, bits, condition):
    sign = 1 << (bits - 1)
    return {2: left < right, 4: left == right, 5: left != right, 12: (left ^ sign) < (right ^ sign)}[condition]


def inputs(case):
    bits, cc = case["bits"], case["guard_condition"]
    sign, mask64 = 1 << (bits - 1), (1 << 64) - 1
    for length in LENGTHS:
        arguments = (0, 1, length, length + 1, -1, -length, sign - 1, sign, sign + 1,
                     sign - length, sign + length, 1 << 32, (1 << 32) + 1, mask64)
        for argument in dict.fromkeys(value & mask64 for value in arguments):
            bypass = compare(*operands(length, argument, bits), bits, cc)
            # The source loop enters its do-while body unconditionally after the guard.
            if length or bypass:
                yield length, argument, bypass


def check_guard(decoder, image, origin, bits, cc):
    rows = tuple(decoder.disasm(bytes.fromhex(image["code"]), origin))
    left, right, argument, length = (reg.lower() for reg in registers(bits))
    expected = (("xor", "eax, eax"), ("mov", f"{left}, {argument}"), ("add", f"{left}, {length}"),
                ("mov", f"{right}, {length}"), ("sub", f"{right}, {argument}"), ("cmp", f"{left}, {right}"))
    assert tuple((row.mnemonic, row.op_str) for row in rows[:6]) == expected
    branch = rows[6]
    assert branch.mnemonic == CONDITIONS[cc]
    target = branch.operands[0].imm
    assert target == origin + image["offsets"][3] and next(row for row in rows if row.address == target).mnemonic == "ret"
    assert rows[7].address == branch.address + branch.size == origin + image["offsets"][1]
    return dict(computation=image["code"][:2 * (branch.address - origin)], branch=branch.bytes.hex(),
                bypass_target=target - origin, fallthrough=rows[7].address - origin)


def witnesses(case):
    counts = Counter()
    bits = case["bits"]
    for length, argument, bypass in inputs(case):
        left, right = operands(length, argument, bits)
        sign_differs = compare(left, right, bits, 2) != compare(left, right, bits, 12)
        counts.update(pairs=1, bypass=bypass, enter=not bypass, signed_unsigned_disagree=sign_differs,
                      packed_entry=not bypass and length > 8, high_word_truncated=bits == 32 and argument >> 32 != 0,
                      equal_nonzero_argument=left == right and argument % (1 << bits) != 0)
    assert all(counts[key] for key in ("bypass", "enter", "signed_unsigned_disagree", "packed_entry", "equal_nonzero_argument"))
    return dict(counts)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    before, after = ComputedGuard(image), ComputedGuard(image)
    encoder, writer = EmissionProbe(image), BranchFixupProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    cases = []
    for bits, cc in product((32, 64), CONDITIONS):
        runs = []
        for frequency in PROFILE_BYPASSES:
            for p in (before, after):
                p.bits, p.guard_condition, p.skipped_count = bits, cc, frequency
            runs.append(build(before, after, encoder, writer, decoder, "overwritten", 2, 4, True))
        assert runs[0] == runs[1]
        case = runs[0]
        case.update(bits=bits, input="fourth_argument", guard_condition=cc,
                    branch=CONDITIONS[cc], profiled_bypasses=list(PROFILE_BYPASSES))
        case["guards"] = [check_guard(decoder, case[key], origin, bits, cc)
                          for key, origin in (("source", SOURCE), ("returned", RETURNED))]
        assert case["guards"][0]["computation"] == case["guards"][1]["computation"]
        case["input_coverage"] = witnesses(case)
        cases.append(case)
    assert len({case["packed_helper"] for case in cases}) == 1
    totals = execute(cases, inputs)
    for case in cases:
        coverage, hardware = case["input_coverage"], case["hardware"]
        assert (hardware["executions"], hardware["bypassed"], hardware["entered_packed_loop"]) == (
            4 * coverage["pairs"], 4 * coverage["bypass"], 2 * coverage["packed_entry"])
    return dict(sha256=REFERENCE_SHA256, native_compilations=len(cases) * len(PROFILE_BYPASSES),
                unique_caller_pairs=len(cases), profiled_entries=40_000, loop_width=8, totals=totals, cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
