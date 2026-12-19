"""Order and number lifted blocks and select the vectorizer's register-preservation regions."""

from collections import deque
from collections.abc import Collection, Mapping, Sequence

from .vector_register_interference import VIRTUAL_BASE


def register_block_visits(successors: Sequence[Sequence[int]], walk: Sequence[int],
                          entries: Collection[int]) -> tuple[tuple[int, bool], ...]:
    """Replay the allocator's predecessor queue. The second field indicates a block emitted on this visit."""
    parents = [set() for _ in successors]
    for block, children in enumerate(successors):
        for child in children:
            parents[child].add(block)

    queue = deque(b for b in walk if b in entries or not parents[b])
    queued = set(queue)
    reachable = set(walk)
    waiting = {b: set() if b in queued else parents[b] & reachable for b in walk}
    finished, visits = set(), []
    while queue:
        block = queue.popleft()
        ready = not waiting[block]
        visits.append((block, ready))
        if ready:
            finished.add(block)
            queued.remove(block)
        else:
            queue.append(block)
        for child in successors[block]:
            if ready or child in queued:
                waiting[child].discard(block)
            if child not in queued and child not in finished:
                queue.append(child)
                queued.add(child)
    return tuple(visits)


def number_register_blocks(order: Sequence[int], statement_counts: Mapping[int, int]) -> dict[int, tuple[int, int]]:
    bounds = {}
    position = 0
    for block in order:
        end = position + 8 * statement_counts[block]
        bounds[block] = position, end
        position = end + 8
    return bounds


def preservation_regions(bounds: Mapping[int, tuple[int, int]], successors: Sequence[Sequence[int]],
                         vector_setup: int, join: int, scalar_setup: int, members: Sequence[int],
                         first_member_reads: Sequence[Sequence[int]]) -> tuple[tuple[int, int], ...]:
    """Append full scaffold and later-member ranges, then the active virtual-read suffix of the first member."""
    packed = successors[vector_setup][0]
    regions = [bounds[b] for b in (vector_setup, packed, join, scalar_setup, *members[1:])]
    start, end = bounds[members[0]]
    for i, reads in enumerate(first_member_reads):
        if any(VIRTUAL_BASE <= r < 1 << 63 for r in reads):
            regions.append((start + 8 * i, end))
            break
    return tuple(regions)
