"""Construct the initial register-value graph for ordinary x86 blocks in Intel's vectorizer."""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import NamedTuple

from .vector_lift_operands import LiftedOperands


class Value(NamedTuple):
    kind: str
    block: int
    index: int


@dataclass
class BlockValues:
    entry: tuple[Value, ...]
    exit: tuple[Value, ...]
    merges: dict[int, tuple[Value, ...]]
    reads: dict[int, tuple[Value, ...]]
    deferred: bool


def initial_value_graph(order: Sequence[int], predecessors: Sequence[Sequence[int]], roots: Collection[int],
                        register_count: int, bodies: Mapping[int, Sequence[tuple[int, LiftedOperands]]]):
    """Link register reads before each write, in the first traversal of a physical-register function."""
    seeds = tuple(Value("entry", -1, r) for r in range(register_count))
    blocks: dict[int, BlockValues] = {}
    for block in order:
        parents = predecessors[block]
        merges: dict[int, tuple[Value, ...]] = {}
        deferred = False
        if block in roots:
            entry = seeds
        else:
            available = [blocks[p].exit for p in parents if p in blocks]
            if not available:
                raise ValueError(f"Reached block {block} before any incoming register state")
            deferred = len(available) != len(parents)
            current = list(available[-1])
            if len(available) > 1 and not deferred:
                for r, incoming in enumerate(zip(*available, strict=True)):
                    if len(set(incoming) - {seeds[r]}) > 1:
                        merges[r] = incoming
                        current[r] = Value("merge", block, r)
            entry = tuple(current)
        current = list(entry)
        reads = {}
        for ordinal, operands in bodies[block]:
            reads[ordinal] = tuple(current[r] for r in operands.reads)
            value = Value("instruction", block, ordinal)
            for r in operands.additional:
                current[r] = value
            if operands.primary:
                current[operands.primary] = value
        blocks[block] = BlockValues(entry, tuple(current), merges, reads, deferred)
    return blocks
