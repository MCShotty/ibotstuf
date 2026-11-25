"""Call graph preparation for profile-directed function ordering."""

from collections.abc import Iterable, Sequence
import math
from typing import NamedTuple

from .control_flow import UNKNOWN_COUNT


class FunctionNode(NamedTuple):
    size: int
    samples: int


class CallSample(NamedTuple):
    caller: int
    callee: int
    weight: float
    offset: float


class CallArc(NamedTuple):
    caller: int
    callee: int
    weight: float
    probability: float
    average_offset: float


class CallGraph(NamedTuple):
    nodes: tuple[FunctionNode, ...]
    arcs: tuple[CallArc, ...]
    predecessors: tuple[tuple[int, ...], ...]
    successors: tuple[tuple[int, ...], ...]


def normalize_call_graph(nodes: Sequence[FunctionNode], calls: Iterable[CallSample]) -> CallGraph:
    """Aggregate calls by function pair and normalize their weight by callee samples."""
    if any(not 0 <= node.size <= 0xFFFFFFFF or not 0 <= node.samples <= UNKNOWN_COUNT for node in nodes):
        raise ValueError("call graph function size or sample count outside native range")
    predecessors, successors = ([[] for _ in nodes] for _ in range(2))
    weights: dict[tuple[int, int], tuple[float, float]] = {}
    for caller, callee, count, offset in calls:
        if not 0 <= caller < len(nodes) or not 0 <= callee < len(nodes):
            raise ValueError("call graph endpoint is outside the graph")
        if not math.isfinite(count) or count < 0 or not 0 <= offset <= nodes[caller].size:
            raise ValueError("call graph weight or offset outside native range")
        count, offset = float(count), float(offset)
        key = caller, callee
        if key in weights:
            weight, weighted_offset = weights[key]
            weights[key] = weight + count, weighted_offset + offset * count
        else:
            weights[key] = count, offset * count
            predecessors[callee].append(caller)
            successors[caller].append(callee)
    arcs = []
    for (caller, callee), (weight, weighted_offset) in weights.items():
        samples = nodes[callee].samples
        probability = weight / samples if samples else (math.inf if weight > 0 else math.nan)
        mean_offset = weighted_offset / weight if weight > 0 else weighted_offset
        arcs.append(CallArc(caller, callee, weight, probability, mean_offset))
    return CallGraph(tuple(nodes), tuple(arcs), tuple(map(tuple, predecessors)), tuple(map(tuple, successors)))
