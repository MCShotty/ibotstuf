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


class PredictorClusterLayout(NamedTuple):
    postorder: tuple[int, ...]
    parents: tuple[int, ...]
    before_sort: tuple[int, ...]
    cluster_order: tuple[int, ...]


class MinBranchClustering(NamedTuple):
    initial_scores: dict[tuple[int, int], int]
    queues: tuple[tuple[tuple[int, int, int, int], ...], ...]
    merges: tuple[tuple[int, int, int], ...]
    clusters: tuple[tuple[int, ...], ...]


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


def min_branch_clusters(graph: Graph, original_indices: Sequence[int]) -> MinBranchClustering:
    """Account for competing edges when selecting each cluster merge."""
    labels = tuple(block.label for block in graph.blocks)
    indices = dict(zip(labels, original_indices, strict=True))
    entry = labels[0]
    outgoing = {block.label: tuple((edge.target, UNKNOWN_COUNT if edge.samples is None else edge.samples)
                                  for edge in block.successors) for block in graph.blocks}
    incoming = {label: [] for label in labels}
    pending = []
    for label, edges in outgoing.items():
        for target, count in edges:
            pending.append((label, target, count))
            incoming[target].append((label, count))

    scores = {}
    for source, target, count in pending:
        cost = sum(weight for other, weight in outgoing[source] if other not in (source, target, entry))
        cost += sum(weight for other, weight in incoming[target] if other not in (source, target))
        scores.setdefault((source, target), _score_add(count, -cost))
    initial_scores = scores.copy()
    clusters = {label: [label] for label in labels}
    owners = {label: label for label in labels}
    queues, merges = [], []
    while True:
        remaining = []
        for source, target, count in pending:
            if source == target or target == entry:
                continue
            first, second = owners[source], owners[target]
            if first != second and clusters[first][-1] == source and clusters[second][0] == target:
                remaining.append((source, target, count))
                continue
            for other, _ in outgoing[source]:
                if other != target:
                    scores[source, other] = _score_add(scores[source, other], count)
            for other, _ in incoming[target]:
                if other != source:
                    scores[other, target] = _score_add(scores[other, target], count)
        remaining.sort(key=lambda row: (-scores[row[:2]], indices[row[0]], indices[row[1]]))
        queues.append(tuple((source, target, count, scores[source, target]) for source, target, count in remaining))
        if not remaining:
            break
        source, target, count = remaining[0]
        pending = remaining[1:]
        first, second = owners[source], owners[target]
        merges.append((source, target, count))
        clusters[first].extend(clusters[second])
        owners.update(dict.fromkeys(clusters[second], first))
        clusters[second].clear()
    return MinBranchClustering(initial_scores, tuple(queues), tuple(merges),
                               tuple(tuple(cluster) for cluster in clusters.values() if cluster))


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


def cluster_densities(clusters: Sequence[tuple[int, ...]], block_counts: Sequence[int],
                      encoded_sizes: Sequence[int]) -> tuple[float, ...]:
    densities = []
    for cluster in clusters:
        samples, size = 0.0, 0
        for node in cluster:
            if encoded_sizes[node]:
                samples += float(block_counts[node])
                size += encoded_sizes[node]
        densities.append(samples / size if size else 0.0)
    return tuple(densities)


def cache_block_layout(clusters: Sequence[tuple[int, ...]], block_counts: Sequence[int],
                       encoded_sizes: Sequence[int], cold_threshold: int) -> CacheBlockLayout:
    """Rank clusters by executions per encoded byte and clear cold block counts."""
    densities = cluster_densities(clusters, block_counts, encoded_sizes)
    order = (0, *sorted(range(1, len(clusters)), key=densities.__getitem__, reverse=True))
    cutoff = (block_counts[clusters[0][0]] * cold_threshold & UNKNOWN_COUNT) // 1000
    cleared = tuple(node for index in order if densities[index] < float(cutoff) for node in clusters[index])
    return CacheBlockLayout(densities, order, cutoff, cleared)


def branch_cluster_weights(clustering: BlockClustering, block_count: int) -> tuple[dict[int, int], ...]:
    """Track the original predictor's accumulated cluster-to-cluster counts."""
    owners = list(range(block_count))
    weights = tuple({} for _ in owners)
    merges = iter(clustering.merges)
    next_merge = next(merges, None)

    for source, target, count in clustering.candidates:
        if source == target or target == 0:
            continue
        first, second = owners[source], owners[target]
        if first == second or (source, target, count) != next_merge:
            _add_branch_weight(weights[first], second, count)
            continue
        owners = [first if owner == second else owner for owner in owners]
        _merge_branch_weights(weights, first, second, count)
        next_merge = next(merges, None)
    return weights


def _add_branch_weight(row: dict[int, int], target: int, count: int) -> None:
    row[target] = (row.get(target, 0) + count) & UNKNOWN_COUNT


def _merge_branch_weights(weights: Sequence[dict[int, int]], source: int, target: int, count: int) -> None:
    _add_branch_weight(weights[source], source, count)
    _add_branch_weight(weights[source], source, weights[target].setdefault(source, 0))
    for row in weights:
        _add_branch_weight(row, source, row.setdefault(target, 0))


def min_branch_predictor_weights(graph: Graph, clustering: MinBranchClustering) -> tuple[dict[int, int], ...]:
    """Accumulate the weighted predictor table as the alternate queues are pruned."""
    owners = list(range(len(graph.blocks)))
    weights = tuple({} for _ in owners)
    pending = [(block.label, edge.target, UNKNOWN_COUNT if edge.samples is None else edge.samples)
               for block in graph.blocks for edge in block.successors]
    for queue in clustering.queues:
        live = {row[:3] for row in queue}
        for source, target, count in pending:
            if source != target and target != 0 and (source, target, count) not in live:
                _add_branch_weight(weights[owners[source]], owners[target], count)
        if queue:
            source, target, count, _ = queue[0]
            first, second = owners[source], owners[target]
            owners = [first if owner == second else owner for owner in owners]
            _merge_branch_weights(weights, first, second, count)
            pending = [row[:3] for row in queue[1:]]
    return weights


def _push_cluster(heap: list[int], hole: int, child: int, weights: dict[int, int]) -> None:
    while hole:
        parent = (hole - 1) // 2
        if weights[heap[parent]] <= weights[child]:
            break
        heap[hole] = heap[parent]
        hole = parent
    heap[hole] = child


def _pop_cluster(heap: list[int], weights: dict[int, int]) -> int:
    first = heap[0]
    last = heap.pop()
    if not heap:
        return first
    hole, left = 0, 1
    while left < len(heap):
        right = left + 1
        child = right if right < len(heap) and weights[heap[right]] <= weights[heap[left]] else left
        heap[hole] = heap[child]
        hole = child
        left = 2 * hole + 1
    _push_cluster(heap, hole, last, weights)
    return first


def predictor_precedes(first: int, second: int, parents: Sequence[int], densities: Sequence[float]) -> bool:
    def has_ancestor(node, ancestor):
        node = parents[parents[node]]
        while node:
            if node == ancestor:
                return True
            node = parents[node]
        return False

    if has_ancestor(first, second):
        return False
    return has_ancestor(second, first) or densities[first] > densities[second]


def predictor_cluster_order(active: Sequence[int], weights: Sequence[dict[int, int]],
                            densities: Sequence[float]) -> PredictorClusterLayout:
    """Follow the predictor's weighted DFS and ancestor-aware insertion order."""
    remaining = set(active[1:])
    expanded, postorder = set(), []
    pending = [active[0]]
    parents = [0] * len(weights)
    while pending:
        source = pending[-1]
        if source in expanded:
            postorder.append(pending.pop())
            continue
        expanded.add(source)
        children = []
        for target, count in weights[source].items():
            if count and target in remaining:
                remaining.remove(target)
                parents[target] = source
                children.append(target)
                _push_cluster(children, len(children) - 1, target, weights[source])
        while children:
            pending.append(_pop_cluster(children, weights[source]))

    before_sort = (*reversed(postorder), *(slot for slot in active if slot in remaining))
    result = list(before_sort)
    for slot in range(2, len(result)):
        candidate = result[slot]
        if predictor_precedes(candidate, result[1], parents, densities):
            result[1:slot + 1] = [candidate, *result[1:slot]]
            continue
        while slot > 1 and predictor_precedes(candidate, result[slot - 1], parents, densities):
            result[slot] = result[slot - 1]
            slot -= 1
        result[slot] = candidate
    return PredictorClusterLayout(tuple(postorder), tuple(parents), before_sort, tuple(result))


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
