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


def lifted_successor_words(rows, targets, outgoing):
    """Seed a paired Jcc edge, then attach the last instruction's count and miss to each successor."""
    words = [(0, 0)] * len(targets)
    if len(rows) >= 2:
        prior = rows[-2]
        dest = prior.direct_target()
        if prior.instruction.opcode.startswith('JCC_') and dest in targets:
            words[targets.index(dest)] = outgoing.get(prior.address, {}).get(dest, (0, 0))
    final = outgoing.get(rows[-1].address, {})
    for dest in targets:
        index = targets.index(dest)
        count, misses = final.get(dest, (0, 0))
        words[index] = ((words[index][0] + count) & U64_MAX, misses)
    return tuple(words)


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


def lifted_entry_counts(entry, blocks, incoming):
    """Seed the function entry with all transfers to it before applying local edge weights."""
    counts = dict.fromkeys(blocks, 0)
    counts[entry] = sum(n for n, _ in incoming.get(entry, {}).values()) & U64_MAX
    return counts


def lifted_branch_counts(blocks, weights, entry_counts):
    """Initialize incoming flow and apply Intel's default edge and instruction Count repair."""
    counts = {pc: 0 if seed == U64_MAX else seed for pc, seed in entry_counts.items()}
    floors = {block.start: block.initial_count for block in blocks}
    entry = blocks[0].start
    for block, edges in zip(blocks, weights, strict=True):
        for target, weight in zip(block.successors, edges, strict=True):
            if weight == U64_MAX:
                continue
            if target != entry:
                counts[target] = (counts[target] + weight) & U64_MAX
            floors[block.start] = max(floors[block.start], weight)
            floors[target] = max(floors[target], weight)
    return {pc: max(count, floors[pc]) for pc, count in counts.items()}
