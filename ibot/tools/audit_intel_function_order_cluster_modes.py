"""Connect Intel's decoded call graphs to Pettis–Hansen and seeded random ordering."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_order import ProfiledFunction, pettis_hansen_layout, random_function_clusters
from .audit_intel_function_emission_order import FunctionEmissionOrderProbe
from .audit_intel_function_order_pipeline import ADDRESSES, TLS, FunctionOrderPipelineProbe, expected_graph, verify_placement
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pettis_hansen import MODE as PETTIS_HANSEN, NativePettisHansen
from .audit_intel_random_function_order import DEFAULT_SEED, MODE as RANDOM, SEED, NativeRandomFunctionOrder


RANGES = {"dispatch_to_pettis_hansen_or_seeded_random": (0x382D38, 0x382D6F)}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in ((0x382D44, 0x8693E0), (0x382D54, 0x170B588), (0x382D65, 0x866040)):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", hex(target))
    return dict(ranges=ranges, components=["function-order-pipeline.json", "pettis-hansen.json", "random-function-order.json"],
                synthetic_inputs=["decoded instructions, profile counts and graph flags",
                                  "runtime allocation, copying and CRT thread state",
                                  "writer context rebuilt from the output index handoff"],
                comparison_scope="Equal-weight Pettis–Hansen choices use the observed native hash traversal.")


class ClusterModePipelineProbe(NativePettisHansen, NativeRandomFunctionOrder, FunctionOrderPipelineProbe):
    crt_state_address = TLS + 0x200
    rows = FunctionOrderPipelineProbe.vector

    def __init__(self, image):
        super().__init__(image)
        self.install_pettis_hansen(image)
        self.install_random_function_order(image)

    def record_graph(self, uc, address, size, data):
        super().record_graph(uc, address, size, data)
        self.node_count = len(self.graph.nodes)

    def replay_mode(self, rows, options, mode, seed):
        self.candidates, self.selections = [], []
        self.configure_random_order(seed)
        return self.order_prepared(rows, options, mode=mode)


def compare(image):
    probe, writer = ClusterModePipelineProbe(image), FunctionEmissionOrderProbe(image)
    totals, digest, examples = Counter(), hashlib.sha256(), []
    for layout, counts, samples, states, profiled, weighted, (mode, seed) in product(
        ((0, 1, 2), (2, 0, 1)), ((22, 6, 13), (UNKNOWN_COUNT, 0, 12)),
        ((30, 15, 7), (0, None, 7)), ((2, 2, 2), (1, 1, 1)),
        (False, True), (False, True),
        ((PETTIS_HANSEN, DEFAULT_SEED), *((RANDOM, seed) for seed in (0, DEFAULT_SEED, 0xFFFFFFFF))),
    ):
        rows = tuple(ProfiledFunction(address, None, count, 1.0) for address, count in zip(ADDRESSES, samples, strict=True))
        probe.prepare_order(layout, counts, rows, states, profiled)
        clusters, placement = probe.replay_mode(rows, (1, 1, 0, weighted, 1), mode, seed)
        order, graph = expected_graph(layout, counts, rows, states, profiled, weighted, True)
        if mode == PETTIS_HANSEN:
            expected = pettis_hansen_layout(graph, (tuple(edge[:2] for edge in stage) for stage in probe.candidates))
            assert (tuple(probe.candidates), tuple(probe.selections)) == (expected.candidates, expected.selections)
            totals["pettis_hansen_merges"] += sum(row.oriented is not None for row in expected.selections)
            assert probe.draws == []
        else:
            expected = random_function_clusters(graph, seed)
            state, = probe.get(probe.crt_state_address + 0x28, "I")
            assert (probe.ranked, tuple(probe.merges), state) == expected[:3]
            assert [sample for _, _, sample in expected.selections] == probe.draws and probe.get(SEED, "I") == (seed,)
            totals["random_draws"] += len(probe.draws)
            assert probe.candidates == []
        emitted = verify_placement(probe, writer, order, graph, rows, clusters, placement, expected_clusters=expected.clusters)
        totals.update(runs=1, pettis_hansen_runs=mode == PETTIS_HANSEN, random_runs=mode == RANDOM, graph_nodes=len(graph.nodes),
                      call_arcs=len(graph.arcs), writer_records=len(emitted.emitted))
        digest.update(repr((mode, seed, order, graph, expected, placement, emitted)).encode("ascii"))
        if samples == (30, 15, 7) and states == (2, 2, 2) and profiled and weighted and counts == (22, 6, 13):
            examples.append(dict(mode=mode, seed=seed, layout=layout, node_order=order,
                                 clusters=[row.functions for row in clusters], offsets=placement.offsets))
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
