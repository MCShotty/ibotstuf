"""Profile-directed block ordering and inputs to the ExtTSP worker."""

from collections.abc import Sequence
from random import Random
from typing import NamedTuple

from .control_flow import Graph, UNKNOWN_COUNT


class ExtTSPInputs(NamedTuple):
    sizes: tuple[int, ...]
    counts: tuple[int, ...]
    jumps: tuple[tuple[int, int, int], ...]


class BlockClustering(NamedTuple):
    candidates: tuple[tuple[int, int, int], ...]
    merges: tuple[tuple[int, int, int], ...]
    clusters: tuple[tuple[int, ...], ...]


class CacheBlockLayout(NamedTuple):
    densities: tuple[float, ...]
    cluster_order: tuple[int, ...]
    cold_cutoff: int
    cleared_blocks: tuple[int, ...]


def normal_block_clusters(graph: Graph, original_indices: Sequence[int]) -> BlockClustering:
    """Join the tail and head of distinct clusters in native edge priority order."""
    labels = tuple(block.label for block in graph.blocks)
    indices = dict(zip(labels, original_indices, strict=True))
    edges = ((block.label, edge.target, UNKNOWN_COUNT if edge.samples is None else edge.samples)
             for block in graph.blocks for edge in block.successors)
    candidates = tuple(sorted(edges, key=lambda edge: (-edge[2], indices[edge[0]], indices[edge[1]])))
    clusters = {label: [label] for label in labels}
    cluster_of = {label: label for label in labels}
    merges = []
    for source, target, count in candidates:
        if source == target or target == labels[0]:
            continue
        first, second = cluster_of[source], cluster_of[target]
        head, tail = clusters[first], clusters[second]
        if first == second or head[-1] != source or tail[0] != target:
            continue
        merges.append((source, target, count))
        head.extend(tail)
        cluster_of.update(dict.fromkeys(tail, first))
        tail.clear()
    return BlockClustering(candidates, tuple(merges), tuple(tuple(cluster) for cluster in clusters.values() if cluster))


def seeded_mt19937(seed: int) -> Random:
    words = [seed & 0xFFFFFFFF]
    for index in range(1, 624):
        previous = words[-1]
        words.append((0x6C078965 * (previous ^ (previous >> 30)) + index) & 0xFFFFFFFF)
    generator = Random(0)
    generator.setstate((3, (*words, 624), None))
    return generator


def cluster_shuffle_order(clusters: Sequence[tuple[int, ...]], seed: int) -> tuple[int, ...]:
    """Shuffle whole clusters while preserving the entry cluster and each internal order."""
    shuffled = list(clusters)
    generator = seeded_mt19937(seed)
    for index in range(2, len(shuffled)):
        choices = index
        limit = (1 << 32) // choices * choices
        sample = generator.getrandbits(32)
        while sample >= limit:
            sample = generator.getrandbits(32)
        target = 1 + sample % choices
        shuffled[index], shuffled[target] = shuffled[target], shuffled[index]
    return tuple(node for cluster in shuffled for node in cluster)


def cache_block_layout(clusters: Sequence[tuple[int, ...]], block_counts: Sequence[int],
                       encoded_sizes: Sequence[int], cold_threshold: int) -> CacheBlockLayout:
    """Rank clusters by executions per encoded byte and clear cold block counts."""
    densities = []
    for cluster in clusters:
        samples, size = 0.0, 0
        for node in cluster:
            if encoded_sizes[node]:
                samples += float(block_counts[node])
                size += encoded_sizes[node]
        densities.append(samples / size if size else 0.0)
    order = (0, *sorted(range(1, len(clusters)), key=densities.__getitem__, reverse=True))
    cutoff = (block_counts[clusters[0][0]] * cold_threshold & UNKNOWN_COUNT) // 1000
    cleared = tuple(node for index in order if densities[index] < float(cutoff) for node in clusters[index])
    return CacheBlockLayout(tuple(densities), order, cutoff, cleared)


def ext_tsp_inputs(graph: Graph, measured_sizes: Sequence[int], block_counts: Sequence[int | None]) -> ExtTSPInputs:
    """Build the solver vectors in physical block and successor order."""
    if len(measured_sizes) != len(graph.blocks) or len(block_counts) != len(graph.blocks):
        raise ValueError("ExtTSP requires one size and execution count per block")
    if any(not 0 <= size <= UNKNOWN_COUNT for size in measured_sizes):
        raise ValueError("ExtTSP size outside uint64")
    if any(count is not None and not 0 <= count <= UNKNOWN_COUNT for count in block_counts):
        raise ValueError("ExtTSP execution count outside uint64")
    indices = {block.label: ordinal for ordinal, block in enumerate(graph.blocks)}
    return ExtTSPInputs(
        tuple(max(1, size) for size in measured_sizes),
        tuple(0 if count is None or count == UNKNOWN_COUNT else count for count in block_counts),
        tuple((ordinal, indices[edge.target], UNKNOWN_COUNT if edge.samples is None else edge.samples)
              for ordinal, block in enumerate(graph.blocks) for edge in block.successors),
    )


def tsp_edge_weights(graph: Graph) -> list[list[int]]:
    indices = {block.label: i for i, block in enumerate(graph.blocks)}
    weights = [[0] * len(indices) for _ in indices]
    for source, block in enumerate(graph.blocks):
        for edge in block.successors:
            if edge.samples is not None and edge.samples != UNKNOWN_COUNT:
                weights[source][indices[edge.target]] = edge.samples
    return weights


def _score_add(left: int, right: int) -> int:
    result = (left + right) & UNKNOWN_COUNT
    return result - (1 << 64) if result >= (1 << 63) else result


def precise_tsp_order(graph: Graph) -> tuple[int, ...]:
    """Maximize consecutive edge counts starting at the first physical block."""
    weights = tsp_edge_weights(graph)
    count = len(weights)
    scores = [[-1] * count for _ in range(1 << count)]
    scores[1][0] = 0
    best_score, best_mask, last_block = 0, 1, 0
    for mask in range(1, len(scores)):
        for source, preceding in enumerate(scores[mask]):
            if preceding == -1:
                continue
            for target in range(1, count):
                bit = 1 << target
                if mask & bit:
                    continue
                next_mask = mask | bit
                candidate = _score_add(preceding, weights[source][target])
                current = scores[next_mask][target]
                if current == -1 or candidate > current:
                    current = candidate
                    scores[next_mask][target] = current
                if current > best_score:
                    best_score, best_mask, last_block = current, next_mask, target

    selected = best_mask
    route = [last_block]
    remaining = selected ^ (1 << last_block)
    while remaining:
        candidates = (
            (source, _score_add(preceding, weights[source][last_block]))
            for source, preceding in enumerate(scores[remaining]) if preceding != -1
        )
        last_block, _ = max(candidates, key=lambda candidate: candidate[1])
        route.append(last_block)
        remaining ^= 1 << last_block
    route.reverse()
    route.extend(i for i in range(count) if not selected & (1 << i))
    return tuple(graph.blocks[i].label for i in route)
