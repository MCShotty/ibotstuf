"""Connect Intel's original reorder graph builder, CDSort solver and function indices."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_order import ProfiledFunction, cdsort_cluster, cdsort_inputs
from .audit_intel_cdsort_handoff import CDSORT_MODE, CDSortHandoff
from .audit_intel_cdsort_layout import LLVMCDSort, NativeCDSort
from .audit_intel_function_emission_order import FunctionEmissionOrderProbe
from .audit_intel_function_order_hot_size import FunctionOrderHotSizeProbe
from .audit_intel_function_order_pipeline import ADDRESSES, expected_graph, verify_placement
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges


RANGES = {"enter_cdsort_and_raise_incoming_counts": (0x38274F, 0x38276D),
          "consume_cdsort_solver_permutation": (0x382B68, 0x382B7E)}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in ((0x38275B, 0x8649C0), (0x382B68, 0x86B0F0)):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", hex(target))
    return dict(ranges=ranges, components=["function-order-pipeline.json", "function-order-hot-size.json", "cdsort-layout.json"],
                synthetic_inputs=["decoded blocks and function profile counts", "solver options and runtime allocation and power",
                                  "writer context rebuilt from the output index handoff"])


class CDSortPipelineProbe(NativeCDSort, CDSortHandoff, FunctionOrderHotSizeProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_cdsort_handoff(image, stub_solver=False)
        self.install_native_cdsort(image, supply_aligned_allocator=False)


def compare(image, oracle=None):
    probe, writer = CDSortPipelineProbe(image), FunctionEmissionOrderProbe(image)
    totals, examples, digest = Counter(), [], hashlib.sha256()
    for layout, counts, samples, states, hot, weighted, settings in product(
        ((0, 1, 2), (2, 0, 1)), ((22, 6, 13), (UNKNOWN_COUNT, 0, 12)),
        ((30, 15, 7), (0, None, 7)), ((2, 2, 2), (1, 1, 1)), (False, True), (False, True),
        ({}, {"cache_entries": 2, "cache_size": 16, "max_chain_size": 2}),
    ):
        rows = tuple(ProfiledFunction(address, None, count, 1.0) for address, count in zip(ADDRESSES, samples, strict=True))
        probe.prepare_order(layout, counts, rows, states, True)
        probe.seed_fragments((21, 6), True)
        config = probe.configure(settings)
        clusters, placement = probe.order_prepared(rows, (1, hot, 0, weighted, 1), mode=CDSORT_MODE)
        order, graph = expected_graph(layout, counts, rows, states, True, weighted, True,
                                      has_multiple_fragments=True, use_hot_size=hot)
        inputs = cdsort_inputs(graph)
        assert (probe.actual_config, probe.solver_input) == (config, inputs)
        assert sorted(probe.actual_order) == list(range(len(graph.nodes)))
        if oracle is not None:
            assert probe.actual_order == oracle.order(config, inputs), (config, inputs, probe.actual_order)
        expected_clusters = (cdsort_cluster(probe.actual_order, inputs),)
        emitted = verify_placement(probe, writer, order, graph, rows, clusters, placement, expected_clusters=expected_clusters)
        totals.update(runs=1, graph_nodes=len(graph.nodes), call_arcs=len(inputs.calls), native_merges=probe.merges,
                      raised_counts=sum(count > node.samples for count, node in zip(inputs.counts, graph.nodes, strict=True)),
                      overrides=bool(settings), writer_records=len(emitted.emitted))
        digest.update(repr((order, graph, config, inputs, clusters, placement, emitted)).encode("ascii"))
        if samples == (30, 15, 7) and states == (2, 2, 2) and weighted and counts == (22, 6, 13):
            examples.append(dict(hot_size=hot, layout=layout, config=config, node_order=order,
                                 graph_counts=[node.samples for node in graph.nodes], solver_counts=inputs.counts,
                                 solver_order=probe.actual_order, offsets=placement.offsets))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), examples=examples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--llvm-bridge", type=Path)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    oracle = LLVMCDSort(args.llvm_bridge) if args.llvm_bridge else None
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image, oracle))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
