"""Replay Intel's false-dependency score, budget, and recovery option checks."""

import argparse
from dataclasses import replace
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX,
    UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.false_dependencies import (
    DEFAULT_OPTIONS, MASK32, LaneRange, false_dependency_iteration_allowed, false_dependency_score_eligible,
)
from .audit_intel_false_dep_admission import ARENA, OPTIONS, FalseDependencyAdmissionProbe
from .audit_intel_icp_index_vector import RSP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


SCORE_GATE, RECOVER, NEXT, SELECTED, MISSING_RANGE = 0x36D079, 0x36D110, 0x36D0D0, 0x36D0F9, 0x36D100
FRAME = RSP & -16
STATE = ARENA + 0xC000
ITERATION_GATES = (
    (0x36E424, 0x36E430, 0x36EB21, 0x36E430, UC_X86_REG_RAX, 2),
    (0x371743, 0x37174F, 0x372186, 0x37174F, UC_X86_REG_RAX, 2),
    (0x373BFB, 0x373C0C, 0x373C0C, 0x373C13, UC_X86_REG_RAX, 5),
    (0x373CE9, 0x373CF4, 0x373CF4, 0x373D07, UC_X86_REG_RDX, 3),
    (0x373DAD, 0x373DB9, 0x373DB9, 0x373DBD, UC_X86_REG_RDX, 3),
    (0x376520, 0x376528, 0x376528, 0x37652F, UC_X86_REG_RAX, 2),
)
RECOVERY_GATES = ((0x36D8D0, 0x36D8E2, 0x36DA96, 3), (0x36DAE8, 0x36DAF1, 0x36DB32, 2))
RANGES = {
    "test_simulated_chain_score_and_record_lane_range": (SCORE_GATE, NEXT),
    "next_candidate_boundary": (NEXT, 0x36D0D7),
    "selection_boundary": (SELECTED, 0x36D0FB),
    "missing_range_boundary": (MISSING_RANGE, 0x36D105),
    "recovery_call_boundary": (RECOVER, 0x36D112),
    **{f"iteration_gate_{i}": (entry, end) for i, (entry, end, *_rest) in enumerate(ITERATION_GATES, 1)},
    **{f"register_recovery_gate_{i}": (entry, active) for i, (entry, active, _, _) in enumerate(RECOVERY_GATES, 1)},
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x36D07E], 1) == OPTIONS["min_chain_reduction"].value
    for at, *_ in ITERATION_GATES:
        assert rip_target(instructions[at], 1) == OPTIONS["max_iterations"].value
    for at, *_ in RECOVERY_GATES:
        assert rip_target(instructions[at], 0) == OPTIONS["no_register_recovery"].value
    for site, mnemonic, operands in (
        (0x36D079, "mov", "eax, 0x64"), (0x36D084, "imul", "eax, dword ptr [rdi + 0xa0]"),
        (0x36D08B, "cmp", "dword ptr [rdi + 0x148], eax"), (0x36D091, "ja", "0x36d0d0"),
        (0x36D09D, "movups", "xmmword ptr [rdi + 0x1e8], xmm0"), (0x36D0A4, "je", "0x36d100"),
        (0x36D0AD, "mov", "dword ptr [rdi + 0x1f8], eax"), (0x36D0C7, "call", "0x36d110"),
        (0x36D0CE, "jne", "0x36d0f9"), (0x36D8DC, "jne", "0x36da96"), (0x36DAEF, "jne", "0x36db32"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, recovered_sites={"iteration": [entry for entry, *_ in ITERATION_GATES],
                                                "register_recovery": [entry for entry, *_ in RECOVERY_GATES]},
                synthetic_inputs=["baseline and simulated scores", "candidate lane range and recovery result",
                                  "iteration counters and recovery options"])


class ReductionProbe(FalseDependencyAdmissionProbe):
    def __init__(self, image):
        super().__init__(image)
        branch_targets = {target for _, _, reject, advance, _, _ in ITERATION_GATES for target in (reject, advance)}
        branch_targets.update(target for _, active, bypass, _ in RECOVERY_GATES for target in (active, bypass))
        map_ranges(self.machine, image, (*RANGES.values(), *((target, target + 16) for target in branch_targets)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_write(RECOVER, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.note_recovery, begin=RECOVER, end=RECOVER)
        for site in (NEXT, SELECTED, MISSING_RANGE):
            self.machine.hook_add(UC_HOOK_CODE, self.stop_on_decision, begin=site, end=site)

    def note_recovery(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == STATE
        self.recovery_calls.append(self.get(STATE + 0x1E8, "2Q3I"))
        uc.reg_write(UC_X86_REG_RAX, int(self.recovery_result))

    def stop_on_decision(self, uc, address, size, data):
        uc.emu_stop()

    def score(self, baseline, candidate, percent, range_present, recovery_result, pair, lanes):
        self.put(OPTIONS["min_chain_reduction"].value, "I", percent)
        self.put(STATE + 0xA0, "I", baseline)
        self.put(STATE + 0x148, "I", candidate)
        self.put(STATE + 0x1E8, "2Q3I", 0, 0, MASK32, MASK32, MASK32)
        self.put(FRAME + 0x78, "2Q", *pair)
        self.put(FRAME + 0x28, "3IB", *lanes, range_present)
        self.recovery_result, self.recovery_calls = recovery_result, []
        self.machine.reg_write(UC_X86_REG_RDI, STATE)
        self.machine.reg_write(UC_X86_REG_RSP, FRAME)
        self.machine.emu_start(SCORE_GATE, 0, count=32)
        stop = self.machine.reg_read(UC_X86_REG_RIP)
        assert stop in (NEXT, SELECTED, MISSING_RANGE)
        return stop, self.get(STATE + 0x1E8, "2Q3I"), self.recovery_calls

    def iterate(self, gate, count, limit):
        entry, _, stop, advance, register, instructions = gate
        self.put(OPTIONS["max_iterations"].value, "I", limit)
        self.machine.reg_write(UC_X86_REG_RSP, FRAME)
        self.machine.reg_write(UC_X86_REG_RCX, STATE)
        self.machine.reg_write(UC_X86_REG_RDX, STATE)
        self.machine.reg_write(UC_X86_REG_R8, STATE)
        self.machine.reg_write(UC_X86_REG_R15, STATE)
        self.machine.reg_write(register, count)
        self.machine.emu_start(entry, 0, count=instructions)
        actual = self.machine.reg_read(UC_X86_REG_RIP)
        assert actual in (stop, advance), (hex(entry), hex(actual))
        return actual == advance

    def recovery_enabled(self, gate, disabled):
        entry, active, bypass, instructions = gate
        self.put(OPTIONS["no_register_recovery"].value, "B", disabled)
        self.machine.reg_write(UC_X86_REG_RSP, FRAME)
        self.machine.emu_start(entry, 0, count=instructions)
        actual = self.machine.reg_read(UC_X86_REG_RIP)
        assert actual in (active, bypass)
        return actual == active


def compare(image):
    probe = ReductionProbe(image)
    digest = hashlib.sha256()
    totals = dict(score_cases=0, eligible_scores=0, equal_to_bound=0, chosen_recoveries=0, recovery_refusals=0,
                  missing_ranges=0, iteration_cases=0, iterations_allowed=0, equal_to_cap=0, recovery_option_cases=0)
    baseline_counts = (0, 1, 15, 32, 997, 0x7FFFFFFF, MASK32)
    percentages = (0, 1, DEFAULT_OPTIONS.min_chain_reduction, 75, 100, 101, MASK32)
    pair = (STATE + 0x240, STATE + 0x280)
    for baseline, percent in product(baseline_counts, percentages):
        bound = (baseline * (100 - percent)) & MASK32
        options = replace(DEFAULT_OPTIONS, min_chain_reduction=percent)
        for score, present, recovered, lanes in product(
            sorted({0, MASK32, (bound - 1) & MASK32, bound, (bound + 1) & MASK32}), (False, True), (False, True),
            (LaneRange(1, 32, 128), LaneRange(1, 64, 128)),
        ):
            eligible = false_dependency_score_eligible(baseline, score, options)
            if eligible and present:
                row = (*pair, *lanes)
                expected = (SELECTED if recovered else NEXT, row, [row])
            elif eligible:
                expected = (MISSING_RANGE, (*pair, MASK32, MASK32, MASK32), [])
            else:
                expected = (NEXT, (0, 0, MASK32, MASK32, MASK32), [])
            actual = probe.score(baseline, score, percent, present, recovered, pair, lanes)
            assert actual == expected, (baseline, percent, score, present, recovered, actual, expected)
            digest.update(json.dumps((baseline, percent, score, present, recovered, actual)).encode())
            totals["score_cases"] += 1
            totals["eligible_scores"] += eligible
            totals["equal_to_bound"] += score == bound
            totals["chosen_recoveries"] += actual[0] == SELECTED
            totals["missing_ranges"] += actual[0] == MISSING_RANGE
            totals["recovery_refusals"] += bool(actual[2]) and not recovered

    for gate, limit in product(ITERATION_GATES, (0, 1, 11, DEFAULT_OPTIONS.max_iterations, MASK32)):
        options = replace(DEFAULT_OPTIONS, max_iterations=limit)
        for count in sorted({0, MASK32, (limit - 1) & MASK32, limit, (limit + 1) & MASK32}):
            actual = probe.iterate(gate, count, limit)
            assert actual == false_dependency_iteration_allowed(count, options)
            digest.update(json.dumps((gate[0], count, limit, actual)).encode())
            totals["iteration_cases"] += 1
            totals["iterations_allowed"] += actual
            totals["equal_to_cap"] += count == limit
    for gate, disabled in product(RECOVERY_GATES, (0, 1, 2, 255)):
        actual = probe.recovery_enabled(gate, disabled)
        assert actual == (disabled == 0)
        digest.update(json.dumps((gate[0], disabled, actual)).encode())
        totals["recovery_option_cases"] += 1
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
