"""Expand a decoded function's raw fallthrough ranges and recover its block counts."""

from bisect import bisect_right
from dataclasses import dataclass

from .profile_records import U64_MAX


@dataclass(frozen=True)
class CountBlock:
    start: int
    end: int
    branch: int
    successors: tuple[int, ...]
    initial_count: int


def expand_decoded_ranges(blocks, branches, ranges):
    """Return committed edges, successor weights and block counts for a source-ordered CFG."""
    by_start = {b.start: i for i, b in enumerate(blocks)}
    starts = tuple(by_start)
    outgoing = dict(branches)
    committed = []
    for first, last, samples in ranges:
        i, j = bisect_right(starts, first) - 1, bisect_right(starts, last) - 1
        if i < 0 or j <= i or first >= blocks[i].end or last >= blocks[j].end:
            continue
        path = tuple((blocks[k], blocks[k + 1].start) for k in range(i, j))
        if any(target not in block.successors for block, target in path):
            continue
        for block, target in path:
            pair = block.branch, target
            outgoing[pair] = (outgoing.get(pair, 0) + samples) & U64_MAX
            committed.append((*pair, samples))
    counts = [b.initial_count for b in blocks]
    edges = []
    for i, block in enumerate(blocks):
        weights = tuple(outgoing.get((block.branch, dst), 0) for dst in block.successors)
        counts[i] = max(counts[i], sum(weights) & U64_MAX)
        for dst, weight in zip(block.successors, weights, strict=True):
            counts[i] = max(counts[i], weight)
            counts[by_start[dst]] = max(counts[by_start[dst]], weight)
        edges.append(weights)
    return tuple(committed), tuple(edges), tuple(counts)
