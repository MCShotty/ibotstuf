"""Offline ExtTSP block ordering."""

from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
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


class ChainMerge(NamedTuple):
    into: int
    source: int
    order: tuple[int, ...]


class ExtTSPLayout(NamedTuple):
    order: tuple[int, ...]
    forced_merges: tuple[ChainMerge, ...]
    scored_merges: tuple[ChainMerge, ...]
    adjacent_merges: tuple[ChainMerge, ...]


@dataclass(eq=False, slots=True)
class _Chain:
    nodes: tuple[int, ...]
    size: int
    execution_count: float
    score: float = 0.0
    edges: dict["_Chain", list[Jump]] = field(default_factory=dict)
    pair_scores: dict["_Chain", tuple[float, tuple[int, ...]]] = field(default_factory=dict)

    @property
    def head(self) -> int:
        return self.nodes[0]

    @property
    def density(self) -> float:
        return self.execution_count / self.size


def _forced_links(graph: SolverGraph) -> tuple[list[int | None], list[int | None]]:
    following: list[int | None] = [None] * len(graph.sizes)
    preceding: list[int | None] = [None] * len(graph.sizes)
    for source, successors in enumerate(graph.successors):
        if len(successors) != 1:
            continue
        target, = successors
        if target and len(graph.predecessors[target]) == 1:
            following[source], preceding[target] = target, source
    for node, successor in enumerate(following):
        predecessor = preceding[node]
        if predecessor is None:
            continue
        while successor is not None and successor != node:
            successor = following[successor]
        if successor == node:
            following[predecessor], preceding[node] = None, None
    return following, preceding


class _Solver:
    def __init__(self, graph: SolverGraph, parameters: ExtTSPParameters):
        self.graph = graph
        self.parameters = parameters
        self.chains = [_Chain((node,), size, float(count))
                       for node, (size, count) in enumerate(zip(graph.sizes, graph.counts, strict=True))]
        self.owners = self.chains.copy()
        self.positions = [0] * len(self.chains)
        self.active = [self.chains[node] for node in graph.hot_chains]
        self.following, self.preceding = _forced_links(graph)
        for source, target, indices in graph.chain_edges:
            jumps = [graph.jumps[index] for index in indices]
            left, right = self.chains[source], self.chains[target]
            left.edges[right] = right.edges[left] = jumps

    def merge(self, into: _Chain, source: _Chain, order: tuple[int, ...]) -> ChainMerge:
        merge = ChainMerge(into.head, source.head, order)
        # A directed score depends on the members and jumps of just these two chains.
        for chain in (into, source):
            for neighbor in chain.edges:
                neighbor.pair_scores.pop(chain, None)
            chain.pair_scores.clear()
        into.nodes = order
        into.size = (into.size + source.size) & UNKNOWN_COUNT
        into.execution_count += source.execution_count
        for index, node in enumerate(order):
            self.owners[node], self.positions[node] = into, index
        for adjacent, jumps in source.edges.items():
            target = into if adjacent is source else adjacent
            existing = into.edges.get(target)
            if existing is not None:
                existing.extend(jumps)
            else:
                into.edges[target] = jumps
                if adjacent is not into and adjacent is not source:
                    adjacent.edges[into] = jumps
            if adjacent is not source:
                del adjacent.edges[source]
        source.nodes = ()
        source.edges.clear()
        internal = into.edges.get(into)
        if internal:
            into.score = chain_score(order, self.graph.sizes, internal, self.parameters)
        if source in self.active:
            self.active.remove(source)
        return merge

    def merge_forced(self) -> tuple[ChainMerge, ...]:
        merges = []
        for node, predecessor in enumerate(self.preceding):
            if predecessor is not None:
                continue
            into, successor = self.owners[node], self.following[node]
            while successor is not None:
                source = self.owners[successor]
                merges.append(self.merge(into, source, into.nodes + source.nodes))
                successor = self.following[successor]
        return tuple(merges)

    def candidate_orders(self, into: _Chain, source: _Chain) -> Iterator[tuple[int, ...]]:
        x, y = into.nodes, source.nodes
        yield x + y
        for index in self.graph.incoming_jumps[y[0]]:
            node = self.graph.jumps[index].source
            if self.owners[node] is not into or self.following[node] is not None:
                continue
            cut = self.positions[node] + 1
            if cut < len(x):
                yield x[:cut] + y + x[cut:]
                yield x[cut:] + x[:cut] + y
        for index in self.graph.outgoing_jumps[y[-1]]:
            node = self.graph.jumps[index].target
            cut = self.positions[node]
            if self.owners[node] is into and cut and self.following[x[cut - 1]] is None:
                yield x[:cut] + y + x[cut:]
                yield y + x[cut:] + x[:cut]
        if len(x) <= self.parameters.chain_split_threshold:
            for cut in range(1, len(x)):
                preceding, following = x[cut - 1], x[cut]
                if self.following[preceding] is not None or any(
                    self.graph.jumps[index].target == following for index in self.graph.outgoing_jumps[preceding]
                ):
                    continue
                yield x[:cut] + y + x[cut:]
                yield y + x[cut:] + x[:cut]
                yield x[cut:] + x[:cut] + y

    def best_pair_order(self, into: _Chain, source: _Chain, jumps: list[Jump]) -> tuple[float, tuple[int, ...]]:
        best_gain, best_order = -1.0, ()
        # The source-chain jumps retain their order and score inside the source chain.
        score_jumps = jumps + into.edges.get(into, [])
        entry = into.head == 0 or source.head == 0
        for order in self.candidate_orders(into, source):
            if entry and order[0] != 0:
                continue
            gain = chain_score(order, self.graph.sizes, score_jumps, self.parameters) - into.score
            if gain > SCORE_EPSILON and gain > best_gain + SCORE_EPSILON:
                best_gain, best_order = gain, order
        return best_gain, best_order

    def merge_profitable(self) -> tuple[ChainMerge, ...]:
        merges = []
        while len(self.active) > 1:
            best_gain, best_merge, best_pair = -1.0, None, ()
            for into in self.active:
                for source, jumps in into.edges.items():
                    if into is source or len(into.nodes) + len(source.nodes) >= self.parameters.max_chain_size:
                        continue
                    low, high = sorted((into.density, source.density))
                    if high / low > self.parameters.max_merge_density_ratio:
                        continue
                    if source not in into.pair_scores:
                        into.pair_scores[source] = self.best_pair_order(into, source, jumps)
                    gain, order = into.pair_scores[source]
                    if gain <= SCORE_EPSILON:
                        continue
                    pair = into.head, source.head
                    if gain > best_gain + SCORE_EPSILON or (abs(gain - best_gain) < SCORE_EPSILON and pair < best_pair):
                        best_gain, best_pair, best_merge = gain, pair, (into, source, order)
            if best_merge is None:
                break
            merges.append(self.merge(*best_merge))
        return tuple(merges)

    def merge_adjacent(self) -> tuple[ChainMerge, ...]:
        merges = []
        for source, successors in enumerate(self.graph.successors):
            for target in reversed(successors):
                into, following = self.owners[source], self.owners[target]
                if (into is not following and following.head != 0 and into.nodes[-1] == source
                        and following.head == target and bool(into.execution_count) == bool(following.execution_count)):
                    merges.append(self.merge(into, following, into.nodes + following.nodes))
        return tuple(merges)

    def run(self) -> ExtTSPLayout:
        forced = self.merge_forced()
        scored = self.merge_profitable()
        adjacent = self.merge_adjacent()
        final = sorted((chain for chain in self.chains if chain.nodes),
                       key=lambda chain: (chain.head != 0, -chain.density, chain.head))
        return ExtTSPLayout(tuple(node for chain in final for node in chain.nodes), forced, scored, adjacent)


def solve_ext_tsp(inputs: ExtTSPInputs, parameters: ExtTSPParameters = DEFAULT_PARAMETERS) -> ExtTSPLayout:
    """Order the blocks with forced, profitable, and final adjacency merges."""
    return _Solver(initialize_ext_tsp(inputs), parameters).run()
