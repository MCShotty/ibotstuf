"""Connect the minimum-branch clusterer to Intel's cache, predictor and shuffle modes."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile

from ibot.reference.block_order import (
    cache_block_layout, cluster_densities, cluster_shuffle_order, ext_tsp_inputs, min_branch_clusters,
    min_branch_predictor_weights, precise_tsp_order, predictor_cluster_order,
)
from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.ext_tsp import solve_ext_tsp
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_cache_block_order import CACHE, COLD_THRESHOLD, DENSITY, MODE as CACHE_MODE, CacheBlockOrderProbe
from .audit_intel_cluster_shuffle import DEFAULT_SEED, MODE as SHUFFLE_MODE, SEED, SHUFFLE, ClusterShuffleProbe
from .audit_intel_default_block_order import EXT_SOLVER, EXT_TSP, profile_graph
from .audit_intel_inline_late_cfg import emit, encode_inputs
from .audit_intel_inline_pipeline import MOV
from .audit_intel_inline_profile_layout import INSTALL, RELEASE, SOLVE
from .audit_intel_layout_modes import BLOCK_TABLES, DEFAULT_BLOCK_MODE, DEFAULT_SMALL_THRESHOLD
from .audit_intel_min_branch_clusters import MinBranchClusterProbe, NativeMinBranchClusters
from .audit_intel_normal_block_order import CLUSTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_predictor_block_order import MODE as PREDICTOR_MODE, PREDICTOR, PredictorBlockOrderProbe
from .audit_intel_x86_emission import EmissionProbe


RANGES = {"choose_ordering_strategy_for_alternate_context": (0x330597, 0x330698),
          "install_order_and_destroy_selected_strategy": (0x3306BD, 0x330716)}
WORKERS = {PREDICTOR_MODE: (PREDICTOR, CLUSTER, DENSITY), CACHE_MODE: (CACHE, CLUSTER, DENSITY),
           SHUFFLE_MODE: (SHUFFLE, CLUSTER)}


class MinBranchPredictorProbe(NativeMinBranchClusters, PredictorBlockOrderProbe):
    pass


class MinBranchCacheProbe(NativeMinBranchClusters, CacheBlockOrderProbe):
    pass


class MinBranchShuffleProbe(NativeMinBranchClusters, ClusterShuffleProbe):
    pass


PROBES = {PREDICTOR_MODE: MinBranchPredictorProbe, CACHE_MODE: MinBranchCacheProbe, SHUFFLE_MODE: MinBranchShuffleProbe}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mode in ((0x3305D5, SHUFFLE_MODE), (0x3305F9, DEFAULT_BLOCK_MODE),
                       (0x330624, CACHE_MODE), (0x33064C, PREDICTOR_MODE)):
        assert rip_target(instructions[site], 1) == BLOCK_TABLES[mode]
    assert instructions[0x3306CB].op_str == "qword ptr [rax]"
    assert instructions[0x3306F7].op_str == hex(INSTALL)
    return dict(ranges=ranges, components=["min-branch-clusters.json", "cache-block-order.json",
                                         "cluster-shuffle.json", "predictor-block-order.json", "default-block-order.json"],
                synthetic_inputs=["decoded conditional functions and sized cyclic graphs", "constant profile and seed options",
                                  "original transition-map iteration order and runtime memory services"])


def check_mode(probe, mode, rows, sizes, threshold, option):
    graph = profile_graph(rows)
    if mode != SHUFFLE_MODE and len(rows) <= threshold:
        chosen, changed = probe.order(rows, threshold, mode=mode)
        assert chosen == precise_tsp_order(graph) and probe.layout_calls == [SOLVE, INSTALL, RELEASE]
        assert probe.initial_scores is None and not probe.queues
        return chosen, changed, rows, (), "precise_tsp"

    expected = min_branch_clusters(graph, tuple(range(len(rows))))
    clusters = expected.clusters
    counts = tuple(row[0] for row in rows)
    updated, cleared = rows, ()
    if mode == CACHE_MODE:
        probe.put(COLD_THRESHOLD, "I", option)
        layout = cache_block_layout(clusters, counts, sizes, option)
        cleared = layout.cleared_blocks
        updated = tuple((0, *row[1:]) if i in cleared else row for i, row in enumerate(rows))
    elif mode == PREDICTOR_MODE:
        probe.order_stages = []
    else:
        probe.put(SEED, "I", option)

    chosen, changed = probe.order(rows, threshold, mode=mode, expected_graph=updated)
    assert probe.layout_calls == [*WORKERS[mode], INSTALL, RELEASE]
    probe.check_clustering(expected)
    if mode == PREDICTOR_MODE:
        slots, native = zip(*probe.active_clusters, strict=True)
        assert native == clusters and probe.weights == min_branch_predictor_weights(graph, expected)
        assert tuple(probe.densities[i] for i in slots) == cluster_densities(clusters, counts, sizes)
        prediction = predictor_cluster_order(slots, probe.weights, probe.densities)
        assert (probe.postorder, probe.parents, *probe.order_stages) == prediction
        records = dict(probe.active_clusters)
        expected_order = tuple(block for slot in prediction.cluster_order for block in records[slot])
    elif mode == CACHE_MODE:
        slots, native = zip(*probe.active_clusters, strict=True)
        assert native == clusters and probe.densities == layout.densities and probe.cutoff == layout.cold_cutoff
        assert probe.sorted_clusters == tuple(slots[index] for index in layout.cluster_order)
        expected_order = tuple(block for index in layout.cluster_order for block in clusters[index])
    else:
        records = dict(probe.incoming_clusters)
        assert tuple(records.values()) == clusters and probe.get(SEED, "I") == (option,)
        expected_order = cluster_shuffle_order(clusters, option)
        assert expected_order == tuple(block for index in probe.cluster_order for block in records[index])
    assert chosen == expected_order
    return chosen, changed, updated, cleared, "clustered"


def prepare_graph(probe, profile):
    blocks, _ = probe.prepare_function(16, 1.0)
    sizes = []
    for index, block in enumerate(blocks):
        count = 1 + index % 3
        probe.write_block_code(block, (MOV,) * count, 0)
        probe.put(block + 0x98, "Q", 10 + index * 13)
        sizes.append(3 * count)
    transitions = ((0, 2, 97), (0, 4, 91), (0, 6, 80), (2, 6, 16), (2, 8, 20), (4, 8, 30), (4, 12, 53),
                   (6, 10, 22), (8, 10, 53), (12, 2, 13), (14, 12, 220), (8, 2, 23), (10, 0, 499), (12, 12, 500))
    pairs = tuple((i, i + 1, 1000 + i) for i in range(0, len(blocks), 2))
    for source, target, count in pairs:
        probe.add_edge(blocks[source], blocks[target], count, 0)
    for source, target, count in transitions:
        if profile == "ties":
            count = 20
        elif profile == "zeros":
            count = 0
        elif profile == "unknown" and count in (22, 53):
            count = UNKNOWN_COUNT
        probe.add_edge(blocks[source], blocks[target], count, 0)
    return probe.describe_graph(blocks, ()), tuple(sizes)


def compare(image):
    probes = {mode: probe(image) for mode, probe in PROBES.items()}
    encoder, fixups, padding = EmissionProbe(image), BranchFixupProbe(image), BlockAlignmentProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, witnesses = Counter(), []
    digest = hashlib.sha256()
    for mode, count, right, empty, threshold in product(probes, (4, 10, 11), (False, True), (False, True), (0, DEFAULT_SMALL_THRESHOLD)):
        probe = probes[mode]
        rows, sizes, _ = probe.prepare(count, right, empty, 1.0)
        option = DEFAULT_SEED if mode == SHUFFLE_MODE else 70
        order, changed, updated, cleared, route = check_mode(probe, mode, rows, sizes, threshold, option)
        graph, _, _, _ = probe.repair_and_align(updated)
        body, blocks, _ = encode_inputs(graph, encoder, probe.opcodes)
        binary, branches, _ = emit(blocks, body, fixups, padding, decoder)
        totals.update(functions=1, changed=changed, branch_targets=len(branches), cleared_counts=len(cleared))
        totals[route] += 1
        digest.update(bytes((mode, *order)) + bytes(cleared) + len(binary).to_bytes(4, "little") + binary)

    for mode, profile in product(probes, ("original", "ties", "zeros", "unknown")):
        probe = probes[mode]
        options = (0, 23, DEFAULT_SEED, 0xFFFFFFFF) if mode != PREDICTOR_MODE else (0,)
        for option in options:
            rows, sizes = prepare_graph(probe, profile)
            order, _, _, cleared, route = check_mode(probe, mode, rows, sizes, 0, option)
            assert route == "clustered"
            totals.update(cyclic_graphs=1, cleared_counts=len(cleared))
            if mode == PREDICTOR_MODE:
                totals["predictor_weight_rows"] += sum(map(len, probe.weights))
            digest.update(bytes((mode, *order)) + bytes(cleared))
            if profile == "original":
                witnesses.append(dict(mode=mode, option=option, order=order, cleared=cleared))

    ext = MinBranchClusterProbe(image)
    for count, right in product((10, 11), (False, True)):
        rows, sizes, counts = ext.prepare(count, right, False, 1.0)
        graph = profile_graph(rows)
        chosen, _ = ext.order(rows, DEFAULT_SMALL_THRESHOLD, mode=DEFAULT_BLOCK_MODE)
        if count <= DEFAULT_SMALL_THRESHOLD:
            assert chosen == precise_tsp_order(graph) and ext.layout_calls == [SOLVE, INSTALL, RELEASE]
        else:
            expected = solve_ext_tsp(ext_tsp_inputs(graph, sizes, counts)).order
            assert chosen == expected and ext.layout_calls == [EXT_TSP, EXT_SOLVER, INSTALL, RELEASE]
        assert ext.initial_scores is None and not ext.queues
        totals["ext_tsp_controls"] += 1
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
