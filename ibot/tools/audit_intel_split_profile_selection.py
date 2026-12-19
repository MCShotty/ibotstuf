"""Replay Intel's cache-directed cut selection with native caches and call edges."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from math import isclose
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_splitting import (
    ProfileSplitEstimate, assign_profile_fragments, order_profile_split_functions, profile_caller_distance,
    profile_split_layout_eligible, rebase_profile_trial, score_profile_outgoing_calls, select_profile_split,
)
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_split_pipeline import CONTEXT, expected_measurement
from .audit_intel_split_profile_callers import RANGES as CALLER_RANGES
from .audit_intel_split_profile_cut import (
    ASSIGN, CALL_POWER, CALL_WEIGHT, DEFAULTS, JUMP_POWER, POWER, RANGES as CUT_RANGES, emulate_pow,
)
from .audit_intel_split_profile_measurement import (
    STRATEGY, TRIAL, WARM_NAME_DATA, RANGES as TRIAL_RANGES, ProfileTrialProbe, expected_trial,
)
from .audit_intel_split_profile_outgoing import RANGES as OUTGOING_RANGES
from .audit_intel_split_profile_pipeline import ProfilePipelineProbe
from .audit_intel_split_profile_preparation import BlockCode, DecodedFunction, ProfilePreparationProbe
from .audit_intel_x86_shortening import map_ranges


class NativeSplitSelectionProbe(ProfilePreparationProbe):
    get_cold_section = ProfileTrialProbe.get_cold_section
    start_trial = ProfilePipelineProbe.start_trial
    finish_trial = ProfilePipelineProbe.finish_trial
    record_score = ProfilePipelineProbe.record_score
    record_cut = ProfilePipelineProbe.record_cut

    def __init__(self, image):
        super().__init__(image)
        ranges = (CUT_RANGES | TRIAL_RANGES | CALLER_RANGES | OUTGOING_RANGES).values()
        map_ranges(self.machine, image, (*ranges, (POWER, POWER + 1)), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (WARM_NAME_DATA,), UC_PROT_READ, reuse_pages=True)
        for page in {option & -0x1000 for option in (CALL_WEIGHT, CALL_POWER, JUMP_POWER)}:
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(POWER, b"\xc3")
        self.put(CONTEXT + 0x425, "B", 1)
        for address, callback in ((POWER, emulate_pow), (TRIAL, self.start_trial), (0x37D774, self.finish_trial),
                                  (0x37EF95, self.record_score), (0x37F015, self.record_cut)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def prepare_function_table(self, functions):
        indices = super().prepare_function_table(functions)
        self.pointer = next(pointer for pointer, address in self.addresses.items() if address == self.target_address)
        vector, count = self.get(self.pointer + 0x410, "QI")
        self.blocks = self.get(vector, f"{count}Q")
        for source, edges in zip(self.blocks, self.successors, strict=True):
            if edges:
                assert len(edges) == 1
                (target, edge_count), = edges
                pointers, counts = self.reserve(8), self.reserve(16)
                self.put(pointers, "Q", self.blocks[target])
                self.put(counts, "2Q", edge_count, 0)
                self.put(source + 0x28, "Q2IQ2I", pointers, 1, 1, counts, 1, 1)
                end, = self.get(source + 8, "Q")
                assert self.get(end - 32, "I") == (self.opcodes["RET64"],)
                self.put(source + 8, "Q", end - 32)
        return indices

    def prepare_selection(self, functions, target, edges, weights, align):
        self.target_address, self.successors = target.address, edges
        self.section_names = []
        baseline = self.prepare(functions, align)
        self.baseline_measurements, self.emitted = tuple(self.emitted), []
        self.cut, self.trials, self.scores = None, [], []
        for address, value in zip((JUMP_POWER, CALL_POWER, CALL_WEIGHT), weights, strict=True):
            self.put(address, "d", value)
        return baseline

    def select(self, functions, target, edges, weights, align):
        baseline = self.prepare_selection(functions, target, edges, weights, align)
        begin, length = self.get(self.pointer + 0x410, "QI")
        self.call(ASSIGN, ((UC_X86_REG_RCX, STRATEGY), (UC_X86_REG_RDX, begin),
                           (UC_X86_REG_R8, begin + 8 * length)), count=1_000_000)
        assert not self.locked and not self.symbols_locked
        labels = tuple(self.get(block + 0xBC, "I")[0] for block in self.blocks)
        return baseline, labels


def find_incoming_rows(functions, target, orders, lengths, positions, incoming):
    known = {fn.address: fn for fn in functions}
    ordered = order_profile_split_functions(tuple((fn.address, fn.ordinal) for fn in functions))
    target_order = orders[target.address, 0]
    rows = []
    for address in ordered:
        callee = known[address]
        if not profile_split_layout_eligible(callee.ordinal, callee.samples, callee.quality, len(callee.blocks)):
            continue
        if callee.blocks[0].count in (0, UNKNOWN_COUNT):
            continue
        entry = address, 0
        for source in incoming[orders[entry]]:
            caller, block = source
            if caller != target.address:
                row = profile_caller_distance(target_order, orders[source], orders[entry], positions[source] + lengths[source],
                                              positions[entry], known[caller].blocks[block].count)
                if row is not None:
                    rows.append(row)
    return tuple(rows)


def block_sizes(function, fragments, edges):
    sizes = []
    for i, (block, successors) in enumerate(zip(function.blocks, edges, strict=True)):
        size = 5 * len(block.targets) + block.padding
        if successors:
            target, _ = successors[0]
            if fragments[i] != fragments[target]:
                size += 5
            elif target != i + 1:
                size += 2
        else:
            size += 1
        sizes.append((size, block.alignment, 0))
    return tuple(sizes)


def fixture(shape, layout, low_entry):
    left = DecodedFunction(0x1000, (0, 2, 1)[layout], 70, 1.0, (
        BlockCode(0 if low_entry else 30, 0, (2, 1), 3, 1), BlockCode(75, 0, (2, 1, 2), 1, 8),
    ))
    right = DecodedFunction(0x7000, (2, 1, 0)[layout], 100, 1.0, (
        BlockCode(50, 0, (0, 1, 0), 6, 1), BlockCode(80, 0, (1, 0), 1, 4),
    ))
    rows = ((80, 0, 25, 16, 42, 0), (80, 12, 0, 45, UNKNOWN_COUNT, 0), (80, 50, 17, 0, 0, 0),
            (80, 12), (80, 55, 23, 11, 4))[shape]
    blocks = tuple(BlockCode(count, int(shape == 2 and i >= 4), (0, 2, 0) if i % 2 else (2,), i + 2, 1 if not i else 4)
                   for i, count in enumerate(rows))
    if shape == 4:
        blocks = (*blocks[:-1], BlockCode(rows[-1], 0, (), 0, 1))
    target = DecodedFunction(0x4000, (1, 0, 2)[layout], 200, 1.0, blocks)
    profiles = (
        (((1, 34),), ((3, 10),), ((0, 10),), (), ((2, 24),), ()),
        (((3, 15),), ((2, 19),), (), ((0, 27),), ((2, 2),), ()),
        ((),) * 6,
        ((),) * 2,
        (((4, 80),), ((4, 55),), ((4, 23),), (), ()),
    )
    return (left, target, right), target, profiles[shape]


def compare(image):
    probe = NativeSplitSelectionProbe(image)
    totals = Counter(cases=0, trials=0, scored_cuts=0, skipped_adjacent_cuts=0, grown_trials=0,
                     weighted_incoming_calls=0, cut_before_limit=0, selected_with_warm_blocks=0)
    digest = hashlib.sha256()
    for shape, layout, low_entry, weights, align in product(
        range(5), range(3), (False, True), (DEFAULTS, (0.15, 0.05, 0.0), (0.35, 0.11, 2.0)), (False, True),
    ):
        functions, target, edges = fixture(shape, layout, low_entry)
        baseline, labels = probe.select(functions, target, edges, weights, align)
        (orders, lengths, addresses), _, (_, warm_base), (incoming, outgoing) = baseline
        keys = tuple((target.address, i) for i in range(len(target.blocks)))
        counts = tuple(block.count for block in target.blocks)
        previous = tuple(block.fragment for block in target.blocks)
        initial_sizes = block_sizes(target, previous, edges)
        original_measurement = expected_measurement(previous, tuple((*row, 0) for row in initial_sizes), align)
        assert dict(probe.baseline_measurements)[target.address] == original_measurement
        assert tuple(lengths[key] for key in keys) == tuple(end - begin for begin, end in original_measurement[2])
        boundary = previous.index(1) if 1 in previous else len(previous)
        external = find_incoming_rows(functions, target, orders, lengths, addresses, incoming) if weights[2] else ()
        expected_trials, emissions, estimates = [], [], []
        if len(counts) > 2:
            for cut in range(boundary):
                proposed = tuple(0 if i <= cut else 2 for i in range(boundary)) + previous[boundary:]
                sizes = block_sizes(target, proposed, edges)
                assigned, measured, ranges, _ = expected_trial(previous, sizes, cut, align)
                ends, adjusted = rebase_profile_trial(assigned, ranges, tuple((addresses[k], lengths[k]) for k in keys), cut, warm_base)
                saved = ends[0] - ends[1]
                destinations = tuple((end, count, tuple((orders[entry], addresses[entry]) for entry in outgoing[orders[block]]))
                                     for block, count, (_, end) in zip(keys, counts, adjusted, strict=True))
                score = score_profile_outgoing_calls(destinations, orders[keys[-1]], saved, call_power=weights[1],
                                                     call_weight=weights[2]) if saved >= 0 else 0.0
                estimates.append(ProfileSplitEstimate(*ends, adjusted, score))
                expected_trials.append((cut, ends, adjusted))
                emissions.append((target.address, (assigned, measured, ranges)))
        expected_cut, scores = select_profile_split(counts, previous, edges, estimates, external,
                                                     jump_power=weights[0], call_power=weights[1], call_weight=weights[2])
        scored = {cut for cut, _ in scores}
        assert probe.trials == [row for row in expected_trials if row[0] in scored], (shape, layout, probe.trials, expected_trials)
        assert probe.emitted == [row for i, row in enumerate(emissions) if i in scored], (shape, layout, probe.emitted, emissions)
        assert probe.cut == expected_cut and labels == assign_profile_fragments(counts, previous, expected_cut)
        for (cut, score), (expected_index, expected_score) in zip(probe.scores, scores, strict=True):
            assert cut == expected_index and isclose(score, expected_score, rel_tol=2e-15, abs_tol=1e-14), (
                shape, layout, low_entry, weights, align, cut, score, expected_score,
            )
        totals.update(cases=1, trials=len(probe.trials), scored_cuts=len(probe.scores),
                      skipped_adjacent_cuts=len(expected_trials) - len(scored),
                      grown_trials=sum(after > before for _, (before, after), _ in probe.trials), weighted_incoming_calls=len(external),
                      cut_before_limit=expected_cut is not None and expected_cut < boundary - 1,
                      selected_with_warm_blocks=2 in labels)
        digest.update(json.dumps((shape, layout, low_entry, weights, align, labels, probe.cut, probe.trials, probe.scores)).encode())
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
    result = dict(sha256=digest, comparison=compare(image), native_receipts=["split-profile-preparation.json",
                  "split-profile-pipeline.json", "split-branch-sizing.json"], synthetic_inputs=["decoded x86 functions and CFG profiles",
                  "address tree and symbol associations", "assembler context, ELF section factories and relocation sink",
                  "runtime math, allocation and copying"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
