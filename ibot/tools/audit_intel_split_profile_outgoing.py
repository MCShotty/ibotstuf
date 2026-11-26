"""Replay outgoing call scores for an Intel profile-guided split trial."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from math import isclose
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_splitting import score_profile_outgoing_calls
from .audit_intel_icp_block_materialization import RANGES as MAP_RANGES
from .audit_intel_icp_index_vector import IndexVectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_profile_cut import CALL_POWER, CALL_WEIGHT, OFFSETS, POWER, emulate_pow
from .audit_intel_split_profile_measurement import put_profile_split_cache
from .audit_intel_x86_shortening import map_ranges


ARENA = 0x57F0000
STRATEGY, VECTOR, RESULT = ARENA, ARENA + 0x100, ARENA + 0x200
RANGES = {
    "score_outgoing_profile_calls": (OFFSETS, 0x37EBE2),
    "find_last_block_order": (0x37BEB0, 0x37BF10),
    "lookup_profile_split_cache": MAP_RANGES["lookup_block_symbol"],
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x37E444, "call", "0x37beb0"), (0x37E4BD, "mov", "eax, dword ptr [rbx + 0x7c]"),
        (0x37E6BC, "mov", "rax, qword ptr [rbp + 0x80]"),
        (0x37EB07, "cmp", "qword ptr [rdx + 8], rax"), (0x37EB0D, "sub", "r14, qword ptr [rdi + 8]"),
        (0x37EB25, "mulsd", "xmm6, qword ptr [rip + 0x1e8aee3]"), (0x37EB61, "call", "0x170a9e0"),
        (0x37EB73, "movsd", "qword ptr [rdi + 0x10], xmm6"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, synthetic_inputs=["trial block ranges and profile counts", "outgoing callee-entry lists",
                                  "cached layout orders and entry addresses", "runtime power and allocations"])


class OutgoingScoreProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((POWER, POWER + 1),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(CALL_WEIGHT & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(POWER, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, emulate_pow, begin=POWER, end=POWER)

    def score(self, callers, orders, destinations, cut, saved, weight, power, initial):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.put(CALL_WEIGHT, "d", weight)
        self.put(CALL_POWER, "d", power)
        blocks = tuple(self.reserve(0x100) for _ in callers)
        callees = tuple(self.reserve(0x100) for _ in destinations)
        pointers = self.reserve(8 * len(blocks))
        self.put(pointers, f"{len(blocks)}Q", *blocks)
        self.put(VECTOR, "Q2I", pointers, len(blocks), len(blocks))
        table = self.reserve(16 * (max(orders) + 1))
        self.put(STRATEGY + 0x80, "Q", table)
        for block, order, (end, count, targets) in zip(blocks, orders, callers, strict=True):
            self.put(block + 0x7C, "I", end)
            self.put(block + 0x98, "Q", count)
            if targets:
                rows = self.reserve(8 * len(targets))
                self.put(rows, f"{len(targets)}Q", *(callees[i] for i in targets))
                self.put(table + 16 * order, "Q2I", rows, len(targets), len(targets))
        put_profile_split_cache(self, STRATEGY + 0x20, blocks + callees,
                                (*orders, *(order for order, _ in destinations)))
        put_profile_split_cache(self, STRATEGY + 0x50, callees, (entry for _, entry in destinations))
        self.put(RESULT, "2Q2d", cut, saved, initial, 17.25)
        self.call(OFFSETS, ((UC_X86_REG_RCX, STRATEGY), (UC_X86_REG_RDX, VECTOR),
                            (UC_X86_REG_R8, cut), (UC_X86_REG_R9, RESULT)), count=120_000)
        index, reduction, score, other_score = self.get(RESULT, "2Q2d")
        assert (index, reduction, other_score) == (cut, saved, 17.25)
        return score


def compare(image):
    probe = OutgoingScoreProbe(image)
    totals = Counter(cases=0, emitted_contributions=0, shifted_callees=0, equal_order_callees=0,
                     bypassed_callers=0, wide_distances=0)
    digest = hashlib.sha256()
    for orders, saved, weight, power, start, initial in product(
        ((1, 3, 5, 7), (7, 5, 3, 1), (0, 4, 9, 11)),
        (0, 1, 19, 150), (0.0, 0.95, 1.25), (0.05, 0.5), (0x100, 0x500000000), (0.0, 7.5),
    ):
        destinations = ((0, 41), (1, 63), (5, start), (7, start + 500), (11, start + 14))
        callers = ((13, 60, (1, 2, 2)), (24, 0, (1, 2)), (0xFFFFFFE0, UNKNOWN_COUNT, (0, 4)),
                   (324, 0x8000000000000050, (0, 3, 4)))
        cut = saved % len(callers)
        model_input = tuple((end, count, tuple(destinations[i] for i in targets)) for end, count, targets in callers)
        expected = score_profile_outgoing_calls(model_input, orders[-1], saved, call_weight=weight, call_power=power,
                                                 initial_score=initial)
        observed = probe.score(callers, orders, destinations, cut, saved, weight, power, initial)
        assert isclose(observed, expected, rel_tol=2e-15, abs_tol=1e-14), (
            orders, saved, weight, power, start, initial, observed, expected,
        )
        totals["cases"] += 1
        for end, count, targets in model_input:
            if not weight or count in (0, UNKNOWN_COUNT):
                totals["bypassed_callers"] += 1
                continue
            for order, address in targets:
                shifted = order > orders[-1]
                totals["emitted_contributions"] += 1
                totals["shifted_callees"] += shifted
                totals["equal_order_callees"] += order == orders[-1]
                totals["wide_distances"] += abs(end - ((address - saved * shifted) & UNKNOWN_COUNT)) > 0xFFFFFFFF
        digest.update(json.dumps((orders, cut, saved, weight, power, start, initial, observed)).encode())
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
