"""Replay Intel's ExtTSP defaults, jump score, and chain score."""

import argparse
from dataclasses import fields, replace
import hashlib
from itertools import product
import json
from pathlib import Path
import random
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_XMM0

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.ext_tsp import DEFAULT_PARAMETERS, SCORE_EPSILON, ExtTSPParameters, chain_score, jump_score
from .audit_intel_ext_tsp_graph import DATA, JUMP_SIZE, NODE_SIZE, STATE, ExtTSPGraphProbe, cases as graph_cases
from .audit_intel_icp_call_candidates import ENTRY_SP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


JUMP_SCORE, CHAIN_SCORE = 0x86B6F0, 0x86D460
DISTANCE_SCORE, SCORE_EPSILON_RVA = 0x86B650, 0x1D9F1F8


class Option(NamedTuple):
    name_site: int
    address: int
    initializer: int
    store: int


OPTIONS = {
    "forward_weight_cond": Option(0x233AF4, 0x222AA10, 0x233B13, 0x233B23),
    "forward_weight_uncond": Option(0x233C14, 0x222ACC0, 0x233C33, 0x233C43),
    "backward_weight_cond": Option(0x233D34, 0x222B3E0, 0x233D53, 0x233D63),
    "backward_weight_uncond": Option(0x233E54, 0x222ADA8, 0x233E73, 0x233E83),
    "fallthrough_weight_cond": Option(0x233F74, 0x222A760, 0x233F93, 0x233FA3),
    "fallthrough_weight_uncond": Option(0x234094, 0x222B130, 0x2340B3, 0x2340C3),
    "forward_distance": Option(0x2341AB, 0x222AE90, 0x2341CF, 0x2341CF),
    "backward_distance": Option(0x2342BB, 0x222AF70, 0x2342DF, 0x2342DF),
    "max_chain_size": Option(0x2343CB, 0x222B218, 0x2343EF, 0x2343EF),
    "chain_split_threshold": Option(0x2344DB, 0x222A668, 0x2344FF, 0x2344FF),
    "max_merge_density_ratio": Option(0x2345F4, 0x222AAF8, 0x234613, 0x234623),
}
RANGES = {
    "ext_tsp_cli_initializers": (0x233A80, 0x23466E),
    "select_jump_direction_and_weight": (JUMP_SCORE, 0x86B7A6),
    "decay_jump_weight_with_distance": (DISTANCE_SCORE, 0x86B6E2),
    "score_node_segments_and_jump_groups": (CHAIN_SCORE, 0x86D55F),
    "max_chain_size_gate": (0x86D145, 0x86D172),
    "density_ratio_and_gain_comparison": (0x86D1A1, 0x86D24F),
    "chain_split_threshold_gate": (0x86D976, 0x86D99C),
}
CONSTANTS = ((0x1753F88, 8), (0x1754140, 8), (0x1B6E6E0, 8), (SCORE_EPSILON_RVA, 16))
NODE_SEGMENTS, JUMP_GROUPS, JUMP_VECTORS = (DATA + offset for offset in (0x200, 0x240, 0x260))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for name, option in OPTIONS.items():
        label = "ext-tsp-" + name.replace("_", "-")
        assert image.get_string_at_rva(rip_target(instructions[option.name_site], 1)) == label.encode()
        assert rip_target(instructions[option.store], 0) == option.address
        expected = getattr(DEFAULT_PARAMETERS, name)
        initial = instructions[option.initializer]
        if option.store == option.initializer:
            assert initial.operands[1].imm == expected
        else:
            assert initial.mnemonic == "movsd"
            assert struct.unpack("<d", read_rva(image, rip_target(initial, 1), 8)) == (expected,)
    for site, option in (
        (0x86B704, "fallthrough_weight_cond"), (0x86B70B, "fallthrough_weight_uncond"),
        (0x86B74A, "forward_weight_cond"), (0x86B751, "forward_weight_uncond"), (0x86B75C, "forward_distance"),
        (0x86B77C, "backward_weight_cond"), (0x86B783, "backward_weight_uncond"), (0x86B78E, "backward_distance"),
        (0x86D163, "max_chain_size"), (0x86D1EA, "max_merge_density_ratio"), (0x86D976, "chain_split_threshold"),
    ):
        assert rip_target(instructions[site], 1) == OPTIONS[option].address
    for site, mnemonic, operands in (
        (0x86B656, "ja", "0x86b6e1"), (0x86B6A1, "divsd", "xmm0, xmm1"), (0x86B6B4, "mulsd", "xmm1, xmm3"),
        (0x86D16C, "jae", "0x86d26e"), (0x86D1F2, "ja", "0x86d26e"), (0x86D523, "call", "0x86b6f0"),
        (0x86D52C, "addsd", "xmm2, xmm0"),
    ):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operands), hex(site)
    assert struct.unpack("<d", read_rva(image, SCORE_EPSILON_RVA, 8)) == (SCORE_EPSILON,)
    return dict(ranges=ranges, default_options={"ext-tsp-" + f.name.replace("_", "-"): getattr(DEFAULT_PARAMETERS, f.name)
                                                for f in fields(ExtTSPParameters)}, score_epsilon=SCORE_EPSILON,
                synthetic_inputs=["jump addresses and counts", "node-segment and jump-group order",
                                  "runtime allocation and memory copying"])


class ExtTSPScoreProbe(ExtTSPGraphProbe):
    code_ranges = {**ExtTSPGraphProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        for page in {option.address & -0x1000 for option in OPTIONS.values()}:
            self.machine.mem_map(page, 0x1000)
        map_ranges(self.machine, image, tuple((address, address + length) for address, length in CONSTANTS), UC_PROT_READ)

    def initialize_options(self):
        for name, option in OPTIONS.items():
            fmt = "I" if option.initializer == option.store else "d"
            end = option.store + (10 if fmt == "I" else 8)
            self.run_span(option.initializer, end)
            assert self.get(option.address, fmt) == (getattr(DEFAULT_PARAMETERS, name),)

    def set_options(self, parameters):
        for name, option in OPTIONS.items():
            self.put(option.address, "I" if option.initializer == option.store else "d", getattr(parameters, name))

    def result(self):
        return self.machine.reg_read(UC_X86_REG_XMM0).to_bytes(16, "little")[:8]

    def score_jump(self, source, size, target, count, conditional):
        self.put(ENTRY_SP + 0x28, "B", conditional)
        self.invoke(JUMP_SCORE, source, size, target, count)
        return self.result()

    def score_chain(self, segments, groups):
        nodes = self.rows(STATE + 0x38, NODE_SIZE)
        jumps = self.rows(STATE + 0x50, JUMP_SIZE)
        for index, segment in enumerate(segments):
            storage = self.reserve(8 * len(segment)) if segment else 0
            self.put(NODE_SEGMENTS + 16 * index, "2Q", storage, storage + 8 * len(segment))
            if segment:
                self.put(storage, f"{len(segment)}Q", *(nodes[node] for node in segment))
        for index, group in enumerate(groups):
            storage = self.reserve(8 * len(group)) if group else 0
            vector = JUMP_VECTORS + index * 24
            self.put(JUMP_GROUPS + 8 * index, "Q", vector if group else 0)
            self.put(vector, "3Q", storage, storage + 8 * len(group), storage + 8 * len(group))
            if group:
                self.put(storage, f"{len(group)}Q", *(jumps[jump] for jump in group))
        self.invoke(CHAIN_SCORE, STATE, NODE_SEGMENTS, JUMP_GROUPS)
        position = 0
        for segment in segments:
            for node in segment:
                pointer = nodes[node]
                assert self.get(pointer + 0x28, "Q") == (position,)
                position = (position + self.get(pointer + 0x10, "Q")[0]) & UNKNOWN_COUNT
        return self.result()


def compare(image):
    probe = ExtTSPScoreProbe(image)
    probe.initialize_options()
    totals = dict(default_option_stores=len(OPTIONS), fallthrough=0, forward=0, backward=0,
                  chain_scores=0, chain_jump_rows=0)
    custom = replace(DEFAULT_PARAMETERS, fallthrough_weight_cond=2.0, fallthrough_weight_uncond=0.875,
                     forward_weight_cond=0.25, forward_weight_uncond=0.2, backward_weight_cond=0.3,
                     backward_weight_uncond=0.35, forward_distance=39, backward_distance=8)
    rng = random.Random(0x86D460)
    for parameters in (DEFAULT_PARAMETERS, custom, replace(custom, forward_distance=0, backward_distance=0)):
        probe.set_options(parameters)
        deltas = {0, 1, -1, 2000, -2000}
        deltas.update(parameters.forward_distance + offset for offset in (-1, 0, 1))
        deltas.update(-parameters.backward_distance + offset for offset in (-1, 0, 1))
        for source, size, delta, count, conditional in product(
            (0, 0x800, (1 << 63) + 0x400, UNKNOWN_COUNT - 0x500, UNKNOWN_COUNT - 2),
            (1, 5, 16, 1200), sorted(deltas), (0, 1, 17, (1 << 53) + 1, 1 << 63, UNKNOWN_COUNT), (False, True),
        ):
            end = (source + size) & UNKNOWN_COUNT
            target = (end + delta) & UNKNOWN_COUNT
            actual = probe.score_jump(source, size, target, count, conditional)
            expected = jump_score(source, size, target, count, conditional, parameters)
            assert actual == struct.pack("<d", expected), (source, size, target, count, conditional, expected)
            direction = "fallthrough" if end == target else "forward" if end < target else "backward"
            totals[direction] += 1
        for inputs in graph_cases():
            graph = probe.initialize(inputs)
            order = list(range(len(graph.sizes)))
            rng.shuffle(order)
            split_a, split_b = sorted((rng.randrange(len(order) + 1), rng.randrange(len(order) + 1)))
            segments = (order[:split_a], order[split_a:split_b], order[split_b:])
            jump_indices = list(range(len(graph.jumps)))
            rng.shuffle(jump_indices)
            split = rng.randrange(len(jump_indices) + 1)
            actual = probe.score_chain(segments, (jump_indices[:split], jump_indices[split:]))
            expected = chain_score(order, graph.sizes, [graph.jumps[i] for i in jump_indices], parameters)
            assert actual == struct.pack("<d", expected), (inputs, order, actual, expected)
            totals["chain_scores"] += 1
            totals["chain_jump_rows"] += len(jump_indices)
    return totals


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
