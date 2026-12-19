"""Reaching definitions used to check invariant loop memory bases."""

from collections.abc import Collection, Sequence


def reaching_base_writes(predecessors: Sequence[Sequence[int]], writes: Sequence[Sequence[int]],
                         block: int, before: int, *, entries: Collection[int] = (0,)) -> frozenset[tuple[int, int] | None]:
    """Trace one base register back to full definitions or its incoming value.

    Each block supplies the instruction indexes that define the register in
    execution order. A backedge can reach a definition after the memory access
    in the same block. None represents a value supplied at function entry.
    """
    pending = [(block, before)]
    visited, sites = set(), set()
    while pending:
        current, limit = pending.pop()
        if (current, limit) in visited:
            continue
        visited.add((current, limit))
        writer = next((i for i in reversed(writes[current]) if limit is None or i < limit), None)
        if writer is not None:
            sites.add((current, writer))
        else:
            if current in entries or not predecessors[current]:
                sites.add(None)
            pending.extend((parent, None) for parent in predecessors[current])
    return frozenset(sites)


def invariant_base(sites: Collection[tuple[int, int] | None], members: Collection[int]) -> bool:
    return all(site is None or site[0] not in members for site in sites)
