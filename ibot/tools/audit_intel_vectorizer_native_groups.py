"""Replay native vectorizer admission starting from caller and callee CFGs."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.vectorization import CandidateInstruction, collect_abstract_groups, select_loop_candidates
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_abstract_groups import install_abstract_groups, read_groups
from .audit_intel_vectorizer_callee import Body, DEFAULT_VALUES, expected_callee
from .audit_intel_vectorizer_candidates import COLLECT_ABSTRACT, Call, programs
from .audit_intel_vectorizer_native_admission import VectorizerNativeAdmissionProbe, callee_fixture


AFTER_GROUP_CALLS = (0x33F921, 0x33F506)
RANGES = {
    "build_caller_groups": (0x33F91C, 0x33F921),
    "build_callee_groups": (0x33F501, 0x33F506),
}


def successors_from_predecessors(predecessors):
    return tuple(tuple(target for target, incoming in enumerate(predecessors) for parent in incoming if parent == block)
                 for block in range(len(predecessors)))


def group_callee(bodies):
    outgoing = tuple(body.successors for body in bodies)
    incoming = tuple(tuple(source for source, edges in enumerate(outgoing) for target in edges if target == block)
                     for block in range(len(outgoing)))
    return collect_abstract_groups(outgoing, incoming, tuple(range(len(outgoing))), ())


class VectorizerNativeGroupsProbe(VectorizerNativeAdmissionProbe):
    def __init__(self, image):
        super().__init__(image)
        install_abstract_groups(self, image)
        for address in AFTER_GROUP_CALLS:
            self.machine.hook_add(UC_HOOK_CODE, self.check_groups, begin=address, end=address)

    def prepare_bodies(self, bodies, predecessors, order, profile):
        super().prepare_bodies(bodies, predecessors, order, profile)
        owner = self.functions[0]
        self.owned_blocks = {owner: self.blocks}
        self.caller_functions = {owner}
        self.groups_seen, self.pending_groups = [], None
        for block, successors in zip(self.blocks, successors_from_predecessors(predecessors), strict=True):
            edges = self.reserve(max(8, len(successors) * 8))
            self.put(edges, f"{len(successors)}Q", *(self.blocks[target] for target in successors))
            self.put(block + 0x28, "QII", edges, len(successors), len(successors))
            self.put(block + 0x68, "Q", owner)

    def write_callee(self, function, bodies, regions, symbols):
        assert not regions
        blocks = super().write_callee(function, bodies, regions, symbols)
        for block in blocks:
            self.put(block + 0x68, "Q", function)
        self.owned_blocks[function] = blocks

    def prepare_abstract(self, uc, address, size, data):
        assert self.pending_groups is None and uc.reg_read(UC_X86_REG_RCX) == self.state
        function, output = uc.reg_read(UC_X86_REG_R8), uc.reg_read(UC_X86_REG_RDX)
        assert function in self.functions and self.get(output, "3Q") == (0, 0, 0)
        self.pending_groups = (function, output)

    def check_groups(self, uc, address, size, data):
        assert self.pending_groups is not None
        function, output = self.pending_groups
        assert (function in self.caller_functions) == (address == AFTER_GROUP_CALLS[0])
        groups = read_groups(self, output, self.owned_blocks[function])
        self.groups_seen.append((self.functions.index(function), groups))
        self.pending_groups = None


def callee_cases():
    linear, _ = callee_fixture(16)
    loads = linear[0].rows[:-1]
    yield "linear", linear
    yield "branch", (Body(loads[:8], (1, 2)), Body((*loads[8:], "RET64"), ()), Body(("RET64",), ()))
    yield "short", callee_fixture(15)[0]
    yield "self_loop", (Body(loads, (0, 1)), Body(("RET64",), ()))
    yield "two_block_loop", (Body(loads[:8], (1,)), Body(loads[8:], (0, 2)), Body(("RET64",), ()))
    yield "disconnected_loop", (*linear, Body(("NOOP",), (1,)))
    yield "entry_with_predecessor", (Body((*loads, "RET64"), ()), Body(("NOOP",), (0,)))
    yield "nested_call", callee_fixture(16, ("CALL64r",))[0]


def compare(probe):
    totals, witnesses = Counter(), []
    baseline = callee_fixture(16)[0]
    use_programs = {"exact", "split_groups", "two_callees", "rejected_contributes_to_later_block", "retained_then_empty"}
    selected_programs = tuple((name, rows) for name, rows in programs() if name in use_programs)
    for (name, bodies), (callee_name, first), order, copies, profile in product(
        selected_programs, callee_cases(), ((0, 1), (1, 0)), ((1, 1), (0, 1), (1, 2)), (0, UNKNOWN_COUNT),
    ):
        predecessors = ((1, *(0,) * copies[0]), (0, *(1,) * copies[1]))
        caller_groups = collect_abstract_groups(successors_from_predecessors(predecessors), predecessors, order, ())
        callees = first, baseline
        groups = (caller_groups, *map(group_callee, callees))
        outcomes = {i: expected_callee(callee, groups[i], 0) for i, callee in enumerate(callees, start=1)}
        eligible = {i for i, (admitted, _, _) in outcomes.items() if admitted}
        normalized = tuple(tuple(row.as_instruction() if isinstance(row, Call) else CandidateInstruction(row)
                                 for row in body) for body in bodies)
        expected = select_loop_candidates(normalized, predecessors, order, eligible, eligible)
        actual = probe.replay_integrated(bodies, predecessors, order, profile, tuple((callee, ()) for callee in callees), 16)
        assert actual == expected, (name, callee_name, order, copies, profile, actual, expected)
        observations = [(0, caller_groups)]
        addresses = DEFAULT_VALUES
        for (_, target), (verdict, native_addresses) in zip(actual.callee_checks, probe.verdicts, strict=True):
            allowed, collected, built = outcomes[target]
            if built:
                observations.append((target, groups[target]))
                addresses = collected
            assert (verdict, native_addresses) == (allowed, addresses)
        assert probe.groups_seen == observations and probe.pending_groups is None
        assert probe.constant_addresses() == addresses
        totals.update(cases=1, admitted=bool(actual.blocks), returned_blocks=len(actual.blocks),
                      grouping_calls=len(observations), groups=sum(len(items) for _, items in observations),
                      callee_scans=len(actual.callee_checks), second_pass_scans=sum(late for late, _ in actual.callee_checks))
        if name == "exact" and order == (0, 1) and copies == (1, 1) and profile == UNKNOWN_COUNT:
            first_callee = next((items for function, items in probe.groups_seen if function == 1), None)
            witnesses.append(dict(callee=callee_name, first_callee_groups=first_callee,
                                  returned_blocks=actual.blocks, constant_entries=len(addresses)))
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
    for site in AFTER_GROUP_CALLS:
        assert (instructions[site - 5].mnemonic, instructions[site - 5].op_str) == ("call", hex(COLLECT_ABSTRACT))
    result = dict(sha256=digest, ranges=ranges, grouping="vectorizer-abstract-groups.json",
                  native_admission="vectorizer-native-admission.json",
                  fixtures=["decoded CFGs and profiles", "named data and function indexes",
                            "runtime allocation and lock services"], **compare(VectorizerNativeGroupsProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
