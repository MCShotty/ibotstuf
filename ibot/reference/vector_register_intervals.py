"""Build allocator live intervals by scanning numbered lifted blocks backwards."""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass

from .vector_register_saves import RegisterAccesses


@dataclass(frozen=True)
class BlockRegisterScan:
    block: int
    live_out: frozenset[int]
    entry_endpoints: dict[int, int]


def register_intervals(order: Sequence[int], successors: Sequence[Sequence[int]], bounds: Mapping[int, tuple[int, int]],
                       rows: Mapping[int, Sequence[tuple[int, RegisterAccesses]]], registers: Collection[int],
                       exit_registers: Collection[int]) -> tuple[dict[int, tuple[tuple[int, int], ...]], list[BlockRegisterScan]]:
    """Keep the distinct ranges emitted on every visit, including preliminary visits to loops."""
    segments = {r: set() for r in registers}
    live_in: dict[int, frozenset[int]] = {}
    live_out: dict[int, frozenset[int]] = {}
    scans = []

    def scan(block, outgoing):
        start, end = bounds[block]
        endpoints = dict.fromkeys(outgoing, end)
        for position, accesses in reversed(rows[block]):
            for r in accesses.definitions:
                segments[r].add((position + 5, endpoints.pop(r, position + 8)))
            for r in accesses.reads:
                endpoints.setdefault(r, position + 1)
        for r, last in endpoints.items():
            segments[r].add((start, last))
        live_in[block] = frozenset(endpoints)
        live_out[block] = outgoing
        scans.append(BlockRegisterScan(block, outgoing, endpoints))

    reverse_order = tuple(reversed(order))
    exits = frozenset(exit_registers)
    for block in reverse_order:
        if not successors[block]:
            scan(block, exits)

    nonterminals = [b for b in reverse_order if successors[b]]
    while True:
        previous = len(scans)
        for block in nonterminals:
            outgoing = frozenset().union(*(live_in.get(child, ()) for child in successors[block]))
            if live_out.get(block) != outgoing:
                scan(block, outgoing)
        if len(scans) == previous:
            break
    return {r: tuple(sorted(ranges)) for r, ranges in segments.items()}, scans
