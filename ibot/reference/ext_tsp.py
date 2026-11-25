"""Offline graph preparation for the ExtTSP block-ordering solver."""

from typing import NamedTuple

from .block_order import ExtTSPInputs


class Jump(NamedTuple):
    source: int
    target: int
    count: int
    conditional: bool


class ChainEdge(NamedTuple):
    source: int
    target: int
    jump_indices: tuple[int, ...]


class SolverGraph(NamedTuple):
    sizes: tuple[int, ...]
    counts: tuple[int, ...]
    successors: tuple[tuple[int, ...], ...]
    predecessors: tuple[tuple[int, ...], ...]
    jumps: tuple[Jump, ...]
    outgoing_jumps: tuple[tuple[int, ...], ...]
    incoming_jumps: tuple[tuple[int, ...], ...]
    hot_chains: tuple[int, ...]
    chain_edges: tuple[ChainEdge, ...]


def initialize_ext_tsp(inputs: ExtTSPInputs) -> SolverGraph:
    """Create the topological graph and the weighted chain graph."""
    sizes = tuple(max(size, 1) for size in inputs.sizes)
    counts = list(inputs.counts)
    if len(sizes) != len(counts):
        raise ValueError("ExtTSP size and count vectors differ in length")
    if counts:
        counts[0] = max(counts[0], 1)
    successors, predecessors = ([[] for _ in sizes] for _ in range(2))
    outgoing, incoming = ([[] for _ in sizes] for _ in range(2))
    degree = [0] * len(sizes)
    for source, target, _ in inputs.jumps:
        if not 0 <= source < len(sizes) or not 0 <= target < len(sizes):
            raise ValueError("ExtTSP edge endpoint is outside the graph")
        degree[source] += 1
    jumps = []
    for source, target, count in inputs.jumps:
        if source == target:
            continue
        successors[source].append(target)
        predecessors[target].append(source)
        if count > 0:
            outgoing[source].append(len(jumps))
            incoming[target].append(len(jumps))
            jumps.append(Jump(source, target, count, degree[source] > 1))
            counts[source] = max(counts[source], count)
            counts[target] = max(counts[target], count)

    pairs = {}
    for source, outgoing_jumps in enumerate(outgoing):
        for index in outgoing_jumps:
            target = jumps[index].target
            key = (min(source, target), max(source, target))
            pairs.setdefault(key, []).append(index)
    edges = tuple(ChainEdge(jumps[indices[0]].source, jumps[indices[0]].target, tuple(indices))
                  for indices in pairs.values())
    hot = tuple(index for index, count in enumerate(counts) if count)
    return SolverGraph(sizes, tuple(counts), tuple(map(tuple, successors)), tuple(map(tuple, predecessors)),
                       tuple(jumps), tuple(map(tuple, outgoing)), tuple(map(tuple, incoming)), hot, edges)
