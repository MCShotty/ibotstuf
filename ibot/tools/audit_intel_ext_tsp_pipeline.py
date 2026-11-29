"""Run Intel's ExtTSP measurement, solver and layout installation in one replay."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE

from ibot.reference.ext_tsp import DEFAULT_PARAMETERS, ExtTSPLayout, solve_ext_tsp
from .audit_intel_cold_function_split import LAYOUT_SET, RANGES as SPLIT_RANGES
from .audit_intel_ext_tsp_inputs import FUNCTION, RESULT, SOLVER, ExtTSPInputProbe, cases
from .audit_intel_ext_tsp_layout import MERGE_PHASES, RANGES as SOLVER_RANGES, ExtTSPLayoutProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva


INSTALL_ARGUMENT = RESULT + 0x40
RANGES = {
    "call_solver_and_materialize_output_blocks": (0x81696C, 0x816A17),
    "solve_and_construct_block_order": SOLVER_RANGES["ext_tsp_solver"],
    "install_fragment_layout": SPLIT_RANGES["install_fragment_layout"],
    "append_fragment": SPLIT_RANGES["append_fragment"],
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert (instructions[0x816994].mnemonic, instructions[0x816994].op_str) == ("call", hex(SOLVER))
    assert instructions[0x8169DF].op_str == "rsi, qword ptr [rax + rcx*8]"
    return dict(ranges=ranges, components=["ext-tsp-inputs.json", "ext-tsp-layout.json", "cold-function-split.json"],
                synthetic_inputs=["decoded block bodies, profile counts, and initial layout orders",
                                  "allocator, memory copies and optional local encoder factory"])


class ExtTSPPipelineProbe(ExtTSPInputProbe, ExtTSPLayoutProbe):
    code_ranges = {**ExtTSPLayoutProbe.code_ranges, **ExtTSPInputProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.machine.hook_del(self.solver_hook)
        self.machine.mem_write(SOLVER, read_rva(image, SOLVER, 1))
        self.machine.hook_add(UC_HOOK_CODE, self.record_inputs, begin=SOLVER, end=SOLVER)

    def record_inputs(self, uc, address, size, data):
        self.capture_solver_inputs(uc, address, size, data)
        self.expected_layout = solve_ext_tsp(self.observed, DEFAULT_PARAMETERS)
        self.order = self.expected_layout.order

    def install_order(self, count, prefix):
        order, length, capacity = self.get(RESULT, "Q2I")
        assert length == count + int(prefix) and capacity >= length
        original, = self.get(FUNCTION + 0x410, "Q")
        before = self.get(original, f"{count}Q")
        first = order + 8 * int(prefix)
        after = self.get(first, f"{count}Q")
        assert after == tuple(before[i] for i in self.order)
        self.put(INSTALL_ARGUMENT, "2Q", first, count)
        assert bool(self.invoke(LAYOUT_SET, FUNCTION + 0x400, INSTALL_ARGUMENT) & 255) == (before != after)
        storage, number = self.get(FUNCTION + 0x410, "QI")
        assert number == count and self.get(storage, f"{count}Q") == after
        fragments, number = self.get(FUNCTION + 0x400, "QI")
        assert number == 1
        fragment, = self.get(fragments, "Q")
        assert self.get(fragment, "Q3I") == (FUNCTION + 0x400, 0, 0, count)
        assert tuple(self.get(block + 0xA4, "I")[0] for block in after) == tuple(range(count))
        return tuple(before.index(block) for block in after), before != after

    def pipeline(self, graph, bodies, counts, settings):
        original = tuple(range(len(bodies)))
        self.expected_layout = None
        self.merges = {phase: [] for phase in MERGE_PHASES.values()}
        self.splits = 0
        fragments = ((0, len(original)),) if original else ()
        observed, encoded = self.measure(graph, bodies, counts, fragments, original, instruction_limit=8_000_000, **settings)
        if observed is None:
            assert self.expected_layout is None and not any(self.merges.values())
            return None, 0, False
        order, changed = self.install_order(len(original), settings["prefix"])
        actual = ExtTSPLayout(order, *(tuple(rows) for rows in self.merges.values()))
        assert actual == self.expected_layout
        return actual, encoded, changed


def compare(image):
    probe = ExtTSPPipelineProbe(image)
    totals, witnesses = Counter(), []
    digest = hashlib.sha256()
    for graph, bodies, counts, _, _, settings in cases():
        actual, encoded, changed = probe.pipeline(graph, bodies, counts, settings)
        totals["replays"] += 1
        if actual is None:
            totals["unchanged_without_solver"] += 1
            continue
        totals.update(solver_runs=1, large_functions=len(bodies) > 10, measured_blocks=len(bodies),
                      encoder_calls=encoded, changed_layouts=changed, forced_merges=len(actual.forced_merges),
                      scored_merges=len(actual.scored_merges), adjacent_merges=len(actual.adjacent_merges),
                      scored_splits=probe.splits)
        digest.update(json.dumps(actual._asdict()).encode())
        if changed and len(bodies) in (11, 22) and len(witnesses) < 4:
            witnesses.append(dict(blocks=len(bodies), input_profile_rows=len(probe.observed.jumps),
                                  ordered_blocks=actual.order, instruction_encoder_calls=encoded))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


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
