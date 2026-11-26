"""Replay the original profile2 cut search and fragment assignment."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from math import isclose, pow
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX,
    UC_X86_REG_RDX, UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM7,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_splitting import ProfileSplitEstimate, assign_profile_fragments, select_profile_split
from .audit_intel_icp_index_vector import IndexVectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


ASSIGN, EVALUATE, CALLERS, SIZES, OFFSETS, POWER = 0x37BD90, 0x37EBF0, 0x37D790, 0x37D220, 0x37E3F0, 0x170A9E0
JUMP_POWER, CALL_POWER, CALL_WEIGHT = 0x2209F38, 0x2209D70, 0x2209A10
ARENA = 0x57C0000
STRATEGY, FUNCTION = ARENA, ARENA + 0x200
RANGES = {
    "assign_profile2_fragment_labels": (ASSIGN, 0x37BEAD),
    "select_profile2_cut": (EVALUATE, 0x37F053),
    "find_sole_or_labeled_successor": (0x2C42C0, 0x2C42FF),
    "load_jump_power_default": (0x213AA5, 0x213AAD),
    "store_jump_power_default": (0x213AD1, 0x213AD9),
    "load_call_power_default": (0x213975, 0x21397D),
    "store_call_power_default": (0x2139A1, 0x2139A9),
    "load_call_weight_default": (0x213845, 0x21384D),
    "store_call_weight_default": (0x213871, 0x213879),
}
DEFAULTS = (0.15, 0.05, 0.95)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    table = struct.unpack("<4Q", read_rva(image, 0x1B6EAD0, 32))
    assert tuple(value - image.OPTIONAL_HEADER.ImageBase for value in table[1:]) == (0x37BCD0, 0x274520, ASSIGN)
    for load, store, option, value in zip((0x213AA5, 0x213975, 0x213845), (0x213AD1, 0x2139A1, 0x213871),
                                          (JUMP_POWER, CALL_POWER, CALL_WEIGHT), DEFAULTS, strict=True):
        assert rip_target(instructions[store], 0) == option
        assert struct.unpack("<d", read_rva(image, rip_target(instructions[load], 1), 8)) == (value,)
    for site, mnemonic, operands in (
        (0x37BE2E, "call", "0x37ebf0"), (0x37EC83, "cmp", "dword ptr [rax + 0xbc], 1"),
        (0x37ED1D, "cmp", "qword ptr [rbx + r13*8 + 8], rax"), (0x37ED5B, "jb", "0x37ef74"),
        (0x37EF95, "comisd", "xmm7, xmm0"), (0x37EF99, "jbe", "0x37efb5"),
        (0x37EFD2, "cmove", "rbx, rsi"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, defaults=dict(jump_power=DEFAULTS[0], call_power=DEFAULTS[1], call_weight=DEFAULTS[2]),
                synthetic_inputs=["decoded block layout, edges and profile counts", "caller distance and frequency rows",
                                  "per-cut measured sizes, block ranges and outgoing score contributions",
                                  "runtime power, allocation and copying"])


class ProfileSplitProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(JUMP_POWER & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for address, callback in ((CALLERS, self.incoming), (SIZES, self.sizes), (OFFSETS, self.offsets), (POWER, self.power)):
            map_ranges(self.machine, image, ((address, address + 1),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        self.machine.hook_add(UC_HOOK_CODE, self.record_score, begin=0x37EF95, end=0x37EF95)
        self.machine.hook_add(UC_HOOK_CODE, self.record_cut, begin=0x37F015, end=0x37F015)

    def incoming(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == STRATEGY and uc.reg_read(UC_X86_REG_R8) == FUNCTION
        length = 16 * len(self.calls)
        storage = self.reserve(length) if length else 0
        for i, row in enumerate(self.calls):
            self.put(storage + 16 * i, "2Q", *row)
        output = uc.reg_read(UC_X86_REG_RDX)
        self.put(output, "3Q", storage, storage + length, storage + length)
        uc.reg_write(UC_X86_REG_RAX, output)

    def sizes(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == STRATEGY
        self.candidate = uc.reg_read(UC_X86_REG_R9)
        self.measured.append(self.candidate)
        estimate = self.estimates[self.candidate]
        output = uc.reg_read(UC_X86_REG_RDX)
        self.put(output, "2Q", estimate.original_size, estimate.trial_size)
        uc.reg_write(UC_X86_REG_RAX, output)

    def offsets(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == STRATEGY and uc.reg_read(UC_X86_REG_R8) == self.candidate
        estimate = self.estimates[self.candidate]
        output = uc.reg_read(UC_X86_REG_R9)
        assert self.get(output, "2Q") == (self.candidate, estimate.original_size - estimate.trial_size)
        self.put(output + 0x10, "2d", estimate.outgoing_jump_score, estimate.outgoing_call_score)
        for block, positions in zip(self.blocks, estimate.block_ranges, strict=True):
            self.put(block + 0x78, "2I", *positions)

    def power(self, uc, address, size, data):
        value, exponent = (struct.unpack("<d", (uc.reg_read(register) & UNKNOWN_COUNT).to_bytes(8, "little"))[0]
                           for register in (UC_X86_REG_XMM0, UC_X86_REG_XMM1))
        result, = struct.unpack("<Q", struct.pack("<d", pow(value, exponent)))
        uc.reg_write(UC_X86_REG_XMM0, result)

    def record_score(self, uc, address, size, data):
        bits = uc.reg_read(UC_X86_REG_XMM7) & UNKNOWN_COUNT
        score, = struct.unpack("<d", bits.to_bytes(8, "little"))
        self.scores.append((self.candidate, score))

    def record_cut(self, uc, address, size, data):
        self.cut = uc.reg_read(UC_X86_REG_RBX)

    def run(self, counts, fragments, edges, estimates, callers, weights):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.scores, self.measured, self.cut = [], [], None
        self.estimates, self.calls = estimates, callers
        for address, value in zip((JUMP_POWER, CALL_POWER, CALL_WEIGHT), weights, strict=True):
            self.put(address, "d", value)
        self.blocks = tuple(self.reserve(0x100) for _ in counts)
        for block, count, fragment, outgoing in zip(self.blocks, counts, fragments, edges, strict=True):
            self.put(block + 0x68, "Q", FUNCTION)
            self.put(block + 0x98, "Q", count)
            self.put(block + 0xBC, "I", fragment)
            if outgoing:
                targets, rows = self.reserve(8 * len(outgoing)), self.reserve(16 * len(outgoing))
                self.put(block + 0x28, "QI", targets, len(outgoing))
                self.put(block + 0x38, "QI", rows, len(outgoing))
                for index, (target, frequency) in enumerate(outgoing):
                    self.put(targets + index * 8, "Q", self.blocks[target])
                    self.put(rows + index * 16, "2Q", frequency, 0)
        pointers = self.reserve(8 * len(self.blocks))
        self.put(pointers, f"{len(self.blocks)}Q", *self.blocks)
        self.call(ASSIGN, ((UC_X86_REG_RCX, STRATEGY), (UC_X86_REG_RDX, pointers),
                           (UC_X86_REG_R8, pointers + 8 * len(self.blocks))), count=210_000)
        return tuple(self.get(block + 0xBC, "I")[0] for block in self.blocks)


def compare(image):
    probe = ProfileSplitProbe(image)
    fixtures = (
        ((80,), (0,), ((),)),
        ((80, 0), (0, 2), (((1, 80),), ())),
        ((80, 60, 7, 0), (0, 0, 0, 0), (((1, 80),), ((2, 60),), ((3, 7),), ())),
        ((80, 20, 7, 0), (0, 0, 0, 0), (((1, 10), (3, 10)), ((3, 10), (2, 8)), (), ())),
        ((80, 60, 0, 25, 0), (0, 0, 2, 1, 2), (((1, 60), (4, 20)), ((0, 67), (2, 3)), (), ((1, 25),), ())),
        ((80, 0, UNKNOWN_COUNT, 1), (0, 0, 0, 0), (((2, 8), (3, 72)), ((3, 0),), ((0, 200),), ((1, 1),))),
        ((80, 5, 0, 0), (0, 0, 0, 0), ((), (), (), ())),
        ((80, 10, 40, 0, 3), (0, 0, 0, 0, 0), (((4, 4), (1, 1), (2, 35)), ((4, 8),), ((1, 44),), (), ())),
    )
    totals = Counter(cases=0, candidate_cuts=0, scored_cuts=0, grown_trials=0, skipped_edges=0,
                     ties_kept_first=0, positive_winners=0, all_zero_fallbacks=0, cold_blocks=0, warm_blocks=0)
    digest = hashlib.sha256()
    for (number, (counts, previous, edges)), variant, callers, weights in product(
        enumerate(fixtures), range(5), ((), ((32, 6), (1024, 196))), (DEFAULTS, (0.0, 0.0, 0.0), (0.5, 0.25, 1.25)),
    ):
        estimates = []
        for cut in range(len(counts)):
            shrink = (0, 4 * cut, -cut if cut % 2 else 7, -1, 0)[variant]
            gap = (0, 12 * (cut + 1), 61, 0, 0)[variant]
            starts = (7 * i + (gap if i > cut else 0) for i in range(len(counts)))
            ranges = tuple((start, start + 5) for start in starts)
            outgoing_jump = float(cut) if variant == 4 and weights[2] else 0.0
            outgoing_call = float((cut * 5) % 13) if variant == 4 and weights[2] else 0.0
            estimates.append(ProfileSplitEstimate(96, 96 - shrink, ranges, outgoing_jump, outgoing_call))
        cut, predicted = select_profile_split(counts, previous, edges, estimates, callers,
                                              jump_power=weights[0], call_power=weights[1], call_weight=weights[2])
        labels = probe.run(counts, previous, edges, estimates, callers, weights)
        assert probe.cut == cut and labels == assign_profile_fragments(counts, previous, cut), (
            number, variant, callers, weights, probe.cut, cut, labels,
        )
        assert probe.measured == [index for index, _ in predicted]
        for (position, score), (expected_position, expected_score) in zip(probe.scores, predicted, strict=True):
            assert position == expected_position and isclose(score, expected_score, rel_tol=2e-15, abs_tol=1e-14), (
                number, variant, callers, weights, position, score, expected_score,
            )
        totals["cases"] += 1
        if cut is not None:
            limit = next((i for i, fragment in enumerate(previous[1:], 1) if fragment == 1), len(previous))
            best = max((score for _, score in predicted), default=0.0)
            totals["candidate_cuts"] += limit
            totals["scored_cuts"] += len(predicted)
            totals["grown_trials"] += sum(estimates[index].trial_size > 96 for index, _ in predicted)
            totals["skipped_edges"] += limit - len(predicted)
            totals["ties_kept_first"] += best > 0 and sum(score == best for _, score in predicted) > 1
            totals["positive_winners"] += best > 0
            totals["all_zero_fallbacks"] += best == 0
            totals["cold_blocks"] += labels.count(1)
            totals["warm_blocks"] += labels.count(2)
        digest.update(json.dumps((number, variant, callers, weights, cut, labels, probe.scores)).encode())
    return dict(**totals, result_sha256=digest.hexdigest())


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
