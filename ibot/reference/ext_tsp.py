"""Offline ExtTSP graph preparation and scoring."""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import NamedTuple

from .block_order import ExtTSPInputs
from .control_flow import UNKNOWN_COUNT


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


@dataclass(frozen=True, slots=True)
class ExtTSPParameters:
    forward_weight_cond: float = 0.1
    forward_weight_uncond: float = 0.1
    backward_weight_cond: float = 0.1
    backward_weight_uncond: float = 0.1
    fallthrough_weight_cond: float = 1.0
    fallthrough_weight_uncond: float = 1.05
    forward_distance: int = 1024
    backward_distance: int = 640
    max_chain_size: int = 512
    chain_split_threshold: int = 128
    max_merge_density_ratio: float = 100.0


DEFAULT_PARAMETERS = ExtTSPParameters()
SCORE_EPSILON = 1e-8


def jump_score(source: int, size: int, target: int, count: int, conditional: bool,
               parameters: ExtTSPParameters = DEFAULT_PARAMETERS) -> float:
    """Score a jump using the distance from the source block's end."""
    end = (source + size) & UNKNOWN_COUNT
    if end == target:
        weight = parameters.fallthrough_weight_cond if conditional else parameters.fallthrough_weight_uncond
        return float(count) * weight
    if end < target:
        distance, limit = target - end, parameters.forward_distance
        weight = parameters.forward_weight_cond if conditional else parameters.forward_weight_uncond
    else:
        distance, limit = end - target, parameters.backward_distance
        weight = parameters.backward_weight_cond if conditional else parameters.backward_weight_uncond
    if distance > limit:
        return 0.0
    return float(count) * (weight * (1.0 - float(distance) / limit))


def chain_score(order: Sequence[int], sizes: Sequence[int], jumps: Sequence[Jump],
                parameters: ExtTSPParameters = DEFAULT_PARAMETERS) -> float:
    """Score the supplied jumps in their original accumulation order."""
    addresses = {}
    position = 0
    for node in order:
        addresses[node] = position
        position = (position + sizes[node]) & UNKNOWN_COUNT
    score = 0.0
    for jump in jumps:
        score += jump_score(addresses[jump.source], sizes[jump.source], addresses[jump.target],
                            jump.count, jump.conditional, parameters)
    return score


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
