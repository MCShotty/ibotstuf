"""Run the original vectorizer candidate collector with its native callee gate."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RDX, UC_X86_REG_RSP

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.vectorization import CandidateInstruction, select_loop_candidates
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_callee import (
    Body, CONSTANTS, DEFAULT_VALUES, Load, VectorizerCalleeProbe, expected_callee,
)
from .audit_intel_vectorizer_candidates import Call, CHECK_CALLEE, INITIAL_CHECK, SECOND_CHECK, programs


RANGES = {
    "call_native_callee_gate_during_screening": (0x33FC7B, 0x33FC96),
    "call_native_callee_gate_during_recheck": (0x33FF30, 0x33FF40),
}


class VectorizerNativeAdmissionProbe(VectorizerCalleeProbe):
    emulation_budget = 500_000

    def __init__(self, image):
        super().__init__(image)
        for site in (INITIAL_CHECK, SECOND_CHECK):
            self.machine.hook_add(UC_HOOK_CODE, self.observe_verdict, begin=site, end=site)

    def check_callee(self, uc, address, size, data):
        super().check_callee(uc, address, size, data)
        caller, = self.get(uc.reg_read(UC_X86_REG_RSP), "Q")
        callee = self.functions.index(uc.reg_read(UC_X86_REG_RDX))
        assert caller in (INITIAL_CHECK, SECOND_CHECK) and callee != 0
        self.callee_checks.append((caller == SECOND_CHECK, callee))

    def observe_verdict(self, uc, address, size, data):
        verdict = uc.reg_read(UC_X86_REG_RAX) & 255
        assert verdict in (0, 1)
        self.verdicts.append((bool(verdict), self.constant_addresses()))

    def replay_integrated(self, bodies, predecessors, order, profile, callees, capacity):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.histograms, self.callee_checks, self.verdicts = [], [], []
        self.region_groups, self.abstract_calls, self.locked = {}, [], False
        self.prepare_bodies(bodies, predecessors, order, profile)
        symbols = self.prepare_memory_metadata()
        for function, (callee, regions) in zip(self.functions[1:], callees, strict=True):
            self.write_callee(function, callee, regions, symbols)
        self.seed_constants(capacity)
        result = self.collect(True, CONSTANTS)
        assert len(self.verdicts) == len(result.callee_checks)
        return result


def callee_fixture(count, extra=()):
    loads = tuple(Load("a" if i % 2 else "b", 8 * (i - 3)) for i in range(count))
    return (Body((*loads[:count // 2], *extra, *loads[count // 2:], "RET64"), ()),), ((0,),)


def compare(probe):
    positive = callee_fixture(16)
    callee_roles = {
        "both_qualify": (positive, positive),
        "first_has_fifteen": (callee_fixture(15), positive),
        "first_has_seventeen": (callee_fixture(17), positive),
        "first_has_store": (callee_fixture(16, ("MOV64mr",)), positive),
        "second_has_nested_call": (positive, callee_fixture(16, ("CALL64r",))),
        "first_has_register_relative_load": (callee_fixture(15, (Load("a", 0, False),)), positive),
    }
    totals, witnesses = Counter(), []
    for (name, bodies), (callee_case, callees), order, profile, capacity in product(
        programs(), callee_roles.items(), ((0, 1), (1, 0)), (0, UNKNOWN_COUNT), (0, 16),
    ):
        predecessors = ((1, 0), (0, 1))
        normalized = tuple(tuple(row.as_instruction() if isinstance(row, Call) else CandidateInstruction(row)
                                 for row in body) for body in bodies)
        outcomes = {i: expected_callee(*callee, capacity=0) for i, callee in enumerate(callees, start=1)}
        eligible = {i for i, (allowed, _, _) in outcomes.items() if allowed}
        expected = select_loop_candidates(normalized, predecessors, order, eligible, eligible)
        actual = probe.replay_integrated(bodies, predecessors, order, profile, callees, capacity)
        assert actual == expected, (name, callee_case, order, profile, capacity, actual, expected)
        addresses = DEFAULT_VALUES[:capacity]
        groups = [probe.functions[0]]
        verdicts = []
        for _, target in expected.callee_checks:
            allowed, collected, built = outcomes[target]
            if built:
                addresses = collected
                groups.append(probe.functions[target])
            verdicts.append((allowed, addresses))
        assert probe.verdicts == verdicts and probe.constant_addresses() == addresses
        assert probe.abstract_calls == groups
        totals.update(cases=1, selected=bool(actual.blocks), returned_blocks=len(actual.blocks),
                      callee_scans=len(probe.verdicts), successful_callee_scans=sum(ok for ok, _ in probe.verdicts),
                      second_pass_scans=sum(second for second, _ in actual.callee_checks),
                      named_addresses_checked=sum(len(words) for _, words in probe.verdicts))
        if name == "exact" and order == (0, 1) and profile == UNKNOWN_COUNT and capacity == 0:
            witnesses.append(dict(callee_case=callee_case, blocks=actual.blocks,
                                  address_list_sizes=[len(words) for _, words in probe.verdicts]))
    return dict(totals=dict(totals), witnesses=witnesses)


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
    instructions, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    for site in (INITIAL_CHECK - 5, SECOND_CHECK - 5):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", hex(CHECK_CALLEE))
    result = dict(sha256=digest, ranges=ranges, collector="vectorizer-candidates.json", callee="vectorizer-callee.json",
                  fixtures=["decoded caller and callee CFGs", "abstract block groups",
                            "named data and function indexes", "runtime allocation and lock services"],
                  **compare(VectorizerNativeAdmissionProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
