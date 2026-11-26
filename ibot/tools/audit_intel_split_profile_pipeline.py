"""Replay the profile2 evaluator with original measurement and call scoring."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from math import isclose
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R13, UC_X86_REG_RAX, UC_X86_REG_RBX,
    UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_XMM7,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_splitting import (
    ProfileSplitEstimate, assign_profile_fragments, profile_caller_distance, rebase_profile_trial,
    score_profile_outgoing_calls, select_profile_split,
)
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_split_profile_callers import ENUMERATE, QUALITY_ONE, RANGES as CALLER_RANGES
from .audit_intel_split_profile_cut import (
    ASSIGN, CALL_POWER, CALL_WEIGHT, DEFAULTS, JUMP_POWER, POWER, RANGES as CUT_RANGES, emulate_pow,
)
from .audit_intel_split_profile_measurement import (
    STRATEGY, TRIAL, ProfileTrialProbe, expected_trial, put_profile_split_cache,
)
from .audit_intel_split_profile_outgoing import RANGES as OUTGOING_RANGES
from .audit_intel_split_pipeline import CONTEXT, FUNCTION
from .audit_intel_x86_shortening import map_ranges


class ProfilePipelineProbe(ProfileTrialProbe):
    maximum_measurements = 16

    def __init__(self, image):
        super().__init__(image)
        spans = tuple((CUT_RANGES | CALLER_RANGES | OUTGOING_RANGES).values())
        map_ranges(self.machine, image, spans, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((QUALITY_ONE, QUALITY_ONE + 4), (ENUMERATE, ENUMERATE + 1), (POWER, POWER + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for page in {option & -0x1000 for option in (CALL_WEIGHT, CALL_POWER, JUMP_POWER)}:
            if not any(start <= page <= stop for start, stop, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for address, callback in ((ENUMERATE, self.enumerate_functions), (POWER, emulate_pow)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        for address, callback in ((TRIAL, self.start_trial), (0x37D774, self.finish_trial), (0x37EF95, self.record_score),
                                  (0x37F015, self.record_cut)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def enumerate_functions(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == CONTEXT
        self.enumerations += 1
        storage = self.reserve(8 * len(self.functions))
        self.put(storage, f"{len(self.functions)}Q", *self.functions)
        end = storage + 8 * len(self.functions)
        result = uc.reg_read(UC_X86_REG_RDX)
        self.put(result, "3Q", storage, end, end)
        uc.reg_write(UC_X86_REG_RAX, result)

    def start_trial(self, uc, address, size, data):
        self.current_cut = uc.reg_read(UC_X86_REG_R9)

    def finish_trial(self, uc, address, size, data):
        ends = self.get(uc.reg_read(UC_X86_REG_RAX), "2Q")
        ranges = tuple(self.get(block + 0x78, "2I") for block in self.blocks)
        self.trials.append((self.current_cut, ends, ranges))

    def record_score(self, uc, address, size, data):
        bits = uc.reg_read(UC_X86_REG_XMM7) & UNKNOWN_COUNT
        score, = struct.unpack("<d", bits.to_bytes(8, "little"))
        self.scores.append((uc.reg_read(UC_X86_REG_R13), score))

    def record_cut(self, uc, address, size, data):
        self.cut = uc.reg_read(UC_X86_REG_RBX)

    def external_function(self, count):
        fn, entry, caller = self.reserve(0x500), self.reserve(0x100), self.reserve(0x100)
        blocks = self.reserve(0x10)
        self.put(blocks, "2Q", entry, caller)
        self.put(fn + 0x3E0, "QI", blocks, 2)
        self.put(fn + 0x1A8, "Qf", count, 1.0)
        for block in (entry, caller):
            self.put(block + 0x68, "Q", fn)
            self.put(block + 0x98, "Q", count)
        return fn, entry, caller

    def seed_graph(self, original, outside, links):
        addresses, entries, callers = zip(*(self.external_function(count) for _, _, _, count in outside), strict=True)
        self.functions = (FUNCTION, *addresses)
        before_order, after_order = (value[0] for value in outside)
        block_orders = tuple(range(4, 4 + len(self.blocks)))
        capacity = after_order + 2
        incoming, outgoing = self.reserve(16 * capacity), self.reserve(16 * capacity)
        self.put(STRATEGY + 0x68, "Q", incoming)
        self.put(STRATEGY + 0x80, "Q", outgoing)
        self.write_links(incoming, block_orders[0], (callers[1],))
        self.write_links(incoming, after_order, (callers[0],))
        for order, targets in zip(block_orders, links, strict=True):
            if targets:
                self.write_links(outgoing, order, tuple(entries[i] for i in targets))
        put_profile_split_cache(self, STRATEGY + 0x20, self.blocks + entries + callers,
                                block_orders + (before_order, after_order, before_order + 1, after_order + 1))
        put_profile_split_cache(self, STRATEGY + 0x50, self.blocks + entries + callers,
                                (*(start for start, _ in original), *(row[1] for row in outside), *(row[2] for row in outside)))
        put_profile_split_cache(self, STRATEGY + 0x38, self.blocks + callers, (*(length for _, length in original), 8, 8))

    def write_links(self, table, order, links):
        count = len(links)
        nodes = self.reserve(8 * count)
        self.put(nodes, f"{count}Q", *links)
        self.put(table + 16 * order, "Q2I", nodes, count, count)

    def profile(self, decoded, counts, previous, original, warm_start, align, outside, links, weights):
        self.blocks = self.prepare_trial_layout(decoded, counts, previous, warm_start, align)
        self.seed_graph(original, outside, links)
        self.cut, self.trials, self.scores, self.enumerations = None, [], [], 0
        for address, value in zip((JUMP_POWER, CALL_POWER, CALL_WEIGHT), weights, strict=True):
            self.put(address, "d", value)
        pointer, count = self.get(FUNCTION + 0x410, "QI")
        self.call(ASSIGN, ((UC_X86_REG_RCX, STRATEGY), (UC_X86_REG_RDX, pointer),
                           (UC_X86_REG_R8, pointer + 8 * count)), count=600_000)
        assert self.enumerations == int(bool(weights[2]))
        return tuple(self.get(block + 0xBC, "I")[0] for block in self.blocks)


def compare(image):
    probe = ProfilePipelineProbe(image)
    rax = REGISTER, probe.registers["RAX"]
    instructions = {
        "r": ("RET64", (), 1), "n": ("NOOP", (), 1),
        "a": ("ADD64ri8", (rax, rax, (IMMEDIATE, 7)), 4),
        "w": ("MOV64ri", (rax, (IMMEDIATE, 0x102030405060708)), 10),
    }
    fixtures = (
        ((80, 40, 0, 0), (0, 0, 0, 0), ((1, 0, "nr"), (1, 0, "nr"), (1, 0, "wr"), (1, 0, "r"))),
        ((80, 20, 12, 0, 0), (0, 0, 0, 1, 1), ((4, 0, "ar"), (8, 3, "r"), (4, 0, "wr"), (1, 0, "r"), (4, 0, "arn"))),
        ((80, 0, 32, 5, 0, 7), (0, 0, 0, 0, 0, 0),
         ((8, 0, "wrr"), (8, 5, "r"), (4, 0, "ar"), (8, 3, "wr"), (4, 0, "r"), (8, 0, "nr"))),
    )
    totals = Counter(cases=0, trials=0, scored_cuts=0, grown_trials=0, winning_cuts_before_limit=0,
                     positive_winners=0, assignments_with_warm_blocks=0, weighted_calling_functions=0)
    digest = hashlib.sha256()
    for (number, (counts, previous, rows)), step, warm, align, layout, weights in product(
        enumerate(fixtures), (1, 32), (0x800, 0x1100, 0x6000), (False, True), (0, 1),
        (DEFAULTS, (0.15, 0.05, 0.0), (0.15, 0.34, 1.25)),
    ):
        origin = 0x1000
        original = tuple((origin + step * i, step) for i in range(len(counts)))
        decoded = tuple((alignment, limit, 0, tuple(instructions[key][:2] for key in keys))
                        for alignment, limit, keys in rows)
        sizes = tuple((sum(instructions[key][2] for key in keys), alignment, limit) for alignment, limit, keys in rows)
        boundary = previous.index(1) if 1 in previous else len(previous)
        outside = ((1, origin - 256, origin - 32, 27), (len(counts) + 8, origin + 540, origin + 780, 81))
        links = tuple(((0, 1) if i % 2 == layout else (1, 1)) for i in range(len(counts)))
        expected_incoming = tuple(row for row in (
            profile_caller_distance(4, outside[1][0] + 1, 4, outside[1][2] + 8, origin, outside[1][3]),
            profile_caller_distance(4, outside[0][0] + 1, outside[1][0], outside[0][2] + 8, outside[1][1], outside[0][3]),
        ) if row is not None)
        expected_trials, expected_emissions, estimates = [], [], []
        for cut in range(boundary):
            fragments, measurements, ranges, _ = expected_trial(previous, sizes, cut, align)
            ends, adjusted = rebase_profile_trial(fragments, ranges, original, cut, warm)
            expected_trials.append((cut, ends, adjusted))
            expected_emissions.append((fragments, measurements, ranges))
            savings = ends[0] - ends[1]
            scoring_inputs = tuple((end, count, tuple(outside[i][:2] for i in targets))
                                   for (_, end), count, targets in zip(adjusted, counts, links, strict=True))
            outgoing = score_profile_outgoing_calls(scoring_inputs, 3 + len(counts), savings,
                                                     call_power=weights[1], call_weight=weights[2]) if savings >= 0 else 0.0
            estimates.append(ProfileSplitEstimate(*ends, adjusted, outgoing))
        expected_cut, scores = select_profile_split(counts, previous, ((),) * len(counts), estimates, expected_incoming,
                                                     jump_power=weights[0], call_power=weights[1], call_weight=weights[2])
        assigned = probe.profile(decoded, counts, previous, original, warm, align, outside, links, weights)
        assert probe.trials == expected_trials and probe.emitted == expected_emissions, (number, step, warm, align, probe.trials)
        assert probe.cut == expected_cut and assigned == assign_profile_fragments(counts, previous, expected_cut)
        for (cut, score), (expected_index, expected_score) in zip(probe.scores, scores, strict=True):
            assert cut == expected_index and isclose(score, expected_score, rel_tol=2e-15, abs_tol=1e-14), (
                number, step, warm, align, layout, weights, cut, score, expected_score,
            )
        totals["cases"] += 1
        totals["trials"] += len(probe.trials)
        totals["scored_cuts"] += len(probe.scores)
        totals["grown_trials"] += sum(after > before for _, (before, after), _ in probe.trials)
        totals["winning_cuts_before_limit"] += probe.cut < boundary - 1
        totals["positive_winners"] += any(score > 0 for _, score in probe.scores)
        totals["assignments_with_warm_blocks"] += 2 in assigned
        totals["weighted_calling_functions"] += bool(weights[2])
        digest.update(json.dumps((number, step, warm, align, layout, weights, assigned, probe.cut, probe.trials,
                                 probe.emitted, probe.scores)).encode())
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
    result = dict(sha256=digest, comparison=compare(image), native_receipts=[
        "split-profile-cut.json", "split-profile-measurement.json", "split-profile-callers.json", "split-profile-outgoing.json",
    ], synthetic_inputs=["decoded block layout and per-block profile counts", "caller and callee links and initial caches",
                        "assembler context and section factories", "runtime power and allocation"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
