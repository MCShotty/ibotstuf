"""Replay Intel's complete ExtTSP solver and compare every chain merge."""

import argparse
from dataclasses import replace
import hashlib
import json
import math
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP

from ibot.reference.block_order import ExtTSPInputs
from ibot.reference.ext_tsp import DEFAULT_PARAMETERS, SCORE_EPSILON, ChainMerge, ExtTSPLayout, solve_ext_tsp
from .audit_intel_ext_tsp_graph import COUNTS, DATA, EDGES, SIZES, cases as graph_cases
from .audit_intel_ext_tsp_inputs import ExtTSPInputProbe, cases as wrapper_cases
from .audit_intel_ext_tsp_score import ExtTSPScoreProbe
from .audit_intel_icp_call_candidates import ENTRY_SP, RETURN
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import map_ranges


SOLVE, COMMIT_MERGE = 0x86AAF0, 0x86B8E0
RESULT = DATA + 0x320
MERGE_PHASES = {0x86CF28: "forced", 0x86D2CE: "scored", 0x86DC9C: "adjacent"}
RANGES = {
    "ext_tsp_solver": (SOLVE, 0x86B0CC),
    "merge_chain_nodes": (COMMIT_MERGE, 0x86BA60),
    "construct_candidate_segments": (0x86BFF0, 0x86C0DE),
    "merge_forced_pairs": (0x86CDA0, 0x86D07E),
    "select_profitable_merges": (0x86D080, 0x86D460),
    "find_best_pair_gain": (0x86D560, 0x86DC3E),
    "join_adjacent_chains": (0x86DC40, 0x86DDEB),
    "concatenate_chains_by_density": (0x86DDF0, 0x86E162),
}
SUPPORT = {
    "solver_code_and_merge_helpers": (SOLVE, 0x86E190),
    "chain_sort_and_storage": (0x8713D0, 0x874000),
    "reserve_ordinal_vector": (0x1F6490, 0x1F65C5),
    "insert_pointer_range": (0x2B2D60, 0x2B2F43),
    "free_jump_vector": (0x2F30A0, 0x2F310C),
    "find_pointer": (0x3B8340, 0x3B8439),
    "find_different_pointer": (0x3B9480, 0x3B9590),
}
READ_ONLY = (
    (0x1D16318, 0x1D16320), (0x1D9F208, 0x1D9F210), (0x1D9F220, 0x1D9F230), (0x1753FB0, 0x1753FC0),
    (0x215BE84, 0x215BE88),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in (
        (0x86AB8B, 0x86C0E0), (0x86AB95, 0x86CDA0), (0x86AB9F, 0x86D080),
        (0x86ACB4, 0x86DC40), (0x86AD01, 0x86DDF0), (0x86CF23, COMMIT_MERGE),
        (0x86D2C9, COMMIT_MERGE), (0x86DC97, COMMIT_MERGE), (0x86DF7F, 0x8713D0),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.operands[0].imm) == ("call", target), hex(site)
    for site, mnemonic, operands in (
        (0x86CE02, "je", "0x86ce1c"), (0x86CE56, "imul", "rcx, qword ptr [rcx], 0x70"),
        (0x86D246, "jb", "0x86d24f"), (0x86D24D, "jae", "0x86d26e"),
        (0x86DBDD, "cmp", "qword ptr [rcx], 0"), (0x86DC11, "subsd", "xmm0, qword ptr [rsi + 8]"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    support = {name: dict(start_rva=start, end_rva=end, sha256=hashlib.sha256(read_rva(image, start, end-start)).hexdigest())
               for name, (start, end) in SUPPORT.items()}
    return dict(ranges=ranges, support=support, synthetic_inputs=["solver graph arrays and custom option values",
                                                                 "runtime memory allocation, zeroing, and movement"])


class ExtTSPLayoutProbe(ExtTSPScoreProbe):
    code_ranges = {**ExtTSPScoreProbe.code_ranges, **RANGES, **SUPPORT}

    def __init__(self, image):
        super().__init__(image)
        for start, end in READ_ONLY:
            if any(low <= start <= end - 1 <= high for low, high, _ in self.machine.mem_regions()):
                self.machine.mem_write(start, read_rva(image, start, end - start))
            else:
                map_ranges(self.machine, image, ((start, end),), UC_PROT_READ)
        self.machine.hook_add(UC_HOOK_CODE, self.record_merge, begin=COMMIT_MERGE, end=COMMIT_MERGE)
        self.initialize_options()

    def record_merge(self, uc, address, size, data):
        return_address = self.get(uc.reg_read(UC_X86_REG_RSP), "Q")[0]
        self.record_merge_phase(uc, MERGE_PHASES[return_address])

    def record_merge_phase(self, uc, phase):
        into, source, order = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        heads = self.get(into, "Q")[0], self.get(source, "Q")[0]
        nodes = tuple(self.get(node, "Q")[0] for node in self.array(order))
        self.merges[phase].append(ChainMerge(*heads, nodes))
        if phase == "scored":
            self.splits += self.array(order) != self.array(into + 0x20) + self.array(source + 0x20)

    def order(self, inputs, parameters):
        self.prepare(inputs)
        self.set_options(parameters)
        self.merges = {phase: [] for phase in MERGE_PHASES.values()}
        self.splits = 0
        self.put(RESULT, "3Q", 0, 0, 0)
        self.put(ENTRY_SP, "Q", RETURN)
        before = set(self.allocations)
        self.run_span(SOLVE, RETURN, ((UC_X86_REG_RSP, ENTRY_SP), (UC_X86_REG_RCX, RESULT), (UC_X86_REG_RDX, SIZES),
                                      (UC_X86_REG_R8, COUNTS), (UC_X86_REG_R9, EDGES)), instruction_limit=8_000_000)
        order = self.array(RESULT)
        after = set(self.allocations)
        assert before <= after and after - before == ({self.get(RESULT, "Q")[0]} if order else set())
        assert sorted(order) == list(range(len(inputs.sizes))) and (not order or order[0] == 0)
        return ExtTSPLayout(order, *(tuple(rows) for rows in self.merges.values()))


def boundary_cases():
    split = ExtTSPInputs((3, 12, 50, 12), (0,) * 4, ((0, 2, 30), (0, 3, 10), (1, 2, 10)))
    threshold = ExtTSPInputs((1,) * 3, (100, 1, 0), ((0, 1, 1), (0, 2, 0)))
    over_density = threshold._replace(counts=(101, 1, 0))
    close_score = replace(DEFAULT_PARAMETERS, fallthrough_weight_cond=SCORE_EPSILON,
                          forward_weight_cond=0, backward_weight_cond=0)
    tied = ExtTSPInputs((10,) * 4, (0,) * 4, ((0, 1, 7), (0, 2, 7), (1, 3, 7), (2, 3, 7)))
    cycle = ExtTSPInputs((4,) * 5, (0,) * 5, ((1, 3, 0), (3, 2, 0), (2, 1, 0), (0, 4, 10)))
    reverse = ExtTSPInputs((4,) * 4, (0,) * 4, ((1, 2, 0), (1, 3, 0)))
    yield "split_at_limit", split, replace(DEFAULT_PARAMETERS, chain_split_threshold=3), (0, 2, 1, 3), 3
    yield "above_split_limit", split, replace(DEFAULT_PARAMETERS, chain_split_threshold=2), (0, 2, 3, 1), 3
    yield "density_ratio_at_limit", threshold, DEFAULT_PARAMETERS, (0, 1, 2), 1
    yield "density_ratio_above_limit", over_density, DEFAULT_PARAMETERS, (0, 1, 2), 0
    yield "chain_size_at_limit", threshold, replace(DEFAULT_PARAMETERS, max_chain_size=2), (0, 1, 2), 0
    yield "chain_size_below_limit", threshold, replace(DEFAULT_PARAMETERS, max_chain_size=3), (0, 1, 2), 1
    yield "gain_at_epsilon", threshold, close_score, (0, 1, 2), 0
    above_epsilon = replace(close_score, fallthrough_weight_cond=math.nextafter(SCORE_EPSILON, math.inf))
    yield "gain_above_epsilon", threshold, above_epsilon, (0, 1, 2), 1
    yield "tied_pair", tied, DEFAULT_PARAMETERS, (0, 2, 1, 3), 3
    yield "forced_cycle", cycle, DEFAULT_PARAMETERS, (0, 4, 1, 3, 2), 0
    yield "reverse_cold_successors", reverse, DEFAULT_PARAMETERS, (0, 1, 3, 2), 0


def compare(image):
    probe = ExtTSPLayoutProbe(image)
    totals = dict(solver_cases=0, native_wrapper_cases=0, forced_merges=0, scored_merges=0,
                  split_merges=0, adjacent_merges=0, ordered_blocks=0)

    def check(inputs, parameters):
        actual, expected = probe.order(inputs, parameters), solve_ext_tsp(inputs, parameters)
        assert actual == expected, (inputs, parameters, actual, expected)
        totals["solver_cases"] += 1
        totals["forced_merges"] += len(actual.forced_merges)
        totals["scored_merges"] += len(actual.scored_merges)
        totals["split_merges"] += probe.splits
        totals["adjacent_merges"] += len(actual.adjacent_merges)
        totals["ordered_blocks"] += len(actual.order)
        return actual

    for parameters in (DEFAULT_PARAMETERS, replace(DEFAULT_PARAMETERS, chain_split_threshold=0),
                       replace(DEFAULT_PARAMETERS, max_chain_size=3), replace(DEFAULT_PARAMETERS, max_merge_density_ratio=1)):
        for inputs in graph_cases():
            check(inputs, parameters)
    boundaries = {}
    for name, inputs, parameters, order, score_merges in boundary_cases():
        actual = check(inputs, parameters)
        assert (actual.order, len(actual.scored_merges)) == (order, score_merges), (name, actual)
        if name == "tied_pair":
            assert actual.scored_merges[0] == ChainMerge(1, 3, (1, 3))
        boundaries[name] = actual._asdict()
    wrapper = ExtTSPInputProbe(image)
    for graph, bodies, counts, fragments, order, options in wrapper_cases():
        original = tuple(range(len(order)))
        inputs, _ = wrapper.measure(graph, bodies, counts, fragments, original, **options)
        if inputs is not None:
            layout = check(inputs, DEFAULT_PARAMETERS)
            wrapper.measure(graph, bodies, counts, fragments, layout.order, **options)
            totals["native_wrapper_cases"] += 1
    return dict(**totals, boundary_cases=boundaries)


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
