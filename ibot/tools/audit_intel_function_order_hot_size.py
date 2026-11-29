"""Replay Intel's hot-size choices from decoded blocks through function ordering."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_order import ProfiledFunction
from .audit_intel_function_emission_order import FunctionEmissionOrderProbe
from .audit_intel_function_order_pipeline import ADDRESSES, FunctionOrderPipelineProbe, expected_graph, verify_placement
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


RANGES = {
    "choose_function_size_measurement": (0x81DCC0, 0x81DEDE),
    "measure_fragment_size_using_profile_or_split": (0x81DA70, 0x81DCBA),
    "check_number_of_nonempty_function_fragments": (0x2C3860, 0x2C3893),
    "measure_encoded_instruction_range": (0x2AA3B0, 0x2AA528),
    "choose_blocks_for_call_offsets": (0x81D4A0, 0x81D51B),
    "skip_offset_advance_for_unmeasured_instructions": (0x81D70E, 0x81D727),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x2C388C, "cmp", "ecx, 2"), (0x81DADA, "jne", "0x81daf5"),
        (0x81DAED, "call", "0x2aa3b0"), (0x81DB4D, "cmp", "rcx, -1"),
        (0x81DD0E, "call", "0x81da70"), (0x81D4B7, "je", "0x81d863"),
        (0x81D713, "je", "0x81d83f"),
    ):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, components=["function-order-pipeline.json", "inline-call-graph.json", "hfsort-layout.json"],
                synthetic_inputs=["decoded instructions, split-function fragment descriptors and block counts",
                                  "runtime allocation and copying", "writer context rebuilt from the output index handoff"])


class FunctionOrderHotSizeProbe(FunctionOrderPipelineProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (RANGES["measure_encoded_instruction_range"],), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def seed_fragments(self, sizes, recognized):
        function = self.functions[0]
        descriptors = tuple(self.reserve(0x18) for _ in sizes)
        vector = self.reserve(8 * len(sizes))
        self.put(vector, f"{len(sizes)}Q", *descriptors)
        self.put(function + 0x400, "Q2I", vector, len(sizes), len(sizes))
        self.put(function + 0xF8, "B", recognized)
        for descriptor, size in zip(descriptors, sizes, strict=True):
            self.put(descriptor + 0x10, "I", size)


def compare(image):
    probe, writer = FunctionOrderHotSizeProbe(image), FunctionEmissionOrderProbe(image)
    totals, examples, digest = Counter(), [], hashlib.sha256()
    rows = tuple(ProfiledFunction(address, None, count, 1.0) for address, count in zip(ADDRESSES, (30, 15, 7), strict=True))
    states = (2, 2, 2)
    for layout, counts, (fragments, recognized), hot, split_hot, weighted in product(
        ((0, 1, 2), (2, 0, 1)), ((22, 6, 13), (0, 6, 13), (UNKNOWN_COUNT, 0, 12), (0, 0, UNKNOWN_COUNT)),
        (((21, 0), True), ((21, 6), False), ((21, 6), True)), (False, True), (False, True), (False, True),
    ):
        probe.prepare_order(layout, counts, rows, states, True)
        probe.seed_fragments(fragments, recognized)
        graph_options = (1, hot, split_hot, weighted, 1)
        clusters, placement = probe.order_prepared(rows, graph_options)
        split = recognized and sum(size != 0 for size in fragments) >= 2
        node_order, expected = expected_graph(layout, counts, rows, states, True, weighted, True,
                                              has_multiple_fragments=split, use_hot_size=hot, use_split_hot_size=split_hot)
        emitted = verify_placement(probe, writer, node_order, expected, rows, clusters, placement)
        totals.update(runs=1, hot_size=hot and split, split_bases=hot and split and split_hot, arc_offsets=len(expected.arcs),
                      zero_size_functions=sum(node.size == 0 for node in expected.nodes), writer_records=len(emitted.emitted))
        digest.update(repr((node_order, expected, clusters, placement, emitted)).encode("ascii"))
        if counts == (UNKNOWN_COUNT, 0, 12) and split and weighted:
            examples.append(dict(block_order=layout, hot_size=hot, split_hot_size=split_hot, node_size=expected.nodes[0].size,
                                 calls=expected.arcs, clusters=[row.functions for row in clusters]))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), examples=examples)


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
    args.out.write_text(json.dumps(dict(sha256=digest, **observe(args.dll, image), comparison=compare(image)), indent=2) + "\n")


if __name__ == "__main__":
    main()
