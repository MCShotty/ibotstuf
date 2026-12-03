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


def _link_body(block, entry, body):
    current, reads = list(entry), {}
    for ordinal, operands in body:
        reads[ordinal] = tuple(current[r] for r in operands.reads)
        value = Value("instruction", block, ordinal)
        for r in operands.additional:
            current[r] = value
        if operands.primary:
            current[operands.primary] = value
    return tuple(current), reads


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
        end, reads = _link_body(block, entry, bodies[block])
        blocks[block] = BlockValues(entry, end, merges, reads, deferred)
    return blocks


def recover_value_graph(initial: Mapping[int, BlockValues], predecessors: Sequence[Sequence[int]],
                        roots: Collection[int], bodies: Mapping[int, Sequence[tuple[int, LiftedOperands]]]):
    """Follow the original recovery sweeps for physical-register reads and ordinary definitions.

    A deferred join searches all physical registers for distinct incoming definitions. Creating a
    merge switches it to ordinary refresh on the next sweep. Refresh visits the registers read
    before a local definition somewhere in the function. A changed outgoing value requests a
    further sweep even when later blocks have already observed it.
    """
    live_inputs = set()
    for b in initial:
        defined = set()
        for _, operands in bodies[b]:
            live_inputs.update(r for r in operands.reads if r not in defined)
            defined.update(operands.additional)
            if operands.primary:
                defined.add(operands.primary)
    blocks = dict(initial)
    sweeps = []
    while True:
        changed = []
        for b, before in blocks.items():
            if b in roots:
                continue
            current, merges = list(before.entry), dict(before.merges)
            sources = [blocks[p].exit for p in predecessors[b] if p in blocks]
            for r, values in enumerate(zip(*sources, strict=True)):
                if not before.deferred and r not in live_inputs:
                    continue
                definitions = {v for v in values if v.kind != "entry"}
                if r in merges or len(definitions) > 1:
                    merges[r] = values
                    current[r] = Value("merge", b, r)
                elif not before.deferred and definitions:
                    current[r] = next(iter(definitions))
            deferred = before.deferred and len(merges) == len(before.merges)
            entry = tuple(current)
            end, reads = _link_body(b, entry, bodies[b])
            blocks[b] = BlockValues(entry, end, merges, reads, deferred)
            if end != before.exit:
                changed.append(b)
        sweeps.append(tuple(changed))
        if not changed:
            return blocks, tuple(sweeps)
