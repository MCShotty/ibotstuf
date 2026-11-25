"""Offline control-flow normalization for the iBOT reconstruction."""

from dataclasses import dataclass, replace
from enum import StrEnum


class EdgeKind(StrEnum):
    FALLTHROUGH = "fallthrough"
    JUMP = "jump"
    TAKEN = "taken"
    INDIRECT = "indirect"
    EXCEPTION = "exception"


@dataclass(frozen=True, slots=True)
class Edge:
    target: int
    kind: EdgeKind
    samples: int | None = None


@dataclass(frozen=True, slots=True)
class Block:
    label: int
    mnemonics: tuple[str, ...] = ()
    successors: tuple[Edge, ...] = ()


@dataclass(frozen=True, slots=True)
class Graph:
    """An ordered graph with logical edges and decoded block bodies.

    Mnemonics are lowercase and exclude terminators represented by successors.
    Supply anchors for alternate entry points, address-taken labels and metadata
    boundaries. Indirect and exception edge targets are implicit anchors.
    A fallthrough edge describes a branch outcome in the graph. The emitter
    must account for actual adjacency when laying out a binary.
    """

    entry: int
    blocks: tuple[Block, ...]
    anchors: frozenset[int] = frozenset()

    def __post_init__(self) -> None:
        labels = {block.label for block in self.blocks}
        if len(labels) != len(self.blocks):
            raise ValueError("duplicate block label")
        if self.entry not in labels:
            raise ValueError(f"missing entry block {self.entry}")
        unknown_anchors = self.anchors - labels
        if unknown_anchors:
            raise ValueError(f"missing anchor blocks {sorted(unknown_anchors)}")
        for block in self.blocks:
            for edge in block.successors:
                if edge.target not in labels:
                    raise ValueError(
                        f"block {block.label} targets missing block {edge.target}"
                    )
                if edge.samples is not None and edge.samples < 0:
                    raise ValueError(f"negative sample count at block {block.label}")


@dataclass(frozen=True, slots=True)
class ForwardedBlock:
    original: Block
    destination: int


@dataclass(frozen=True, slots=True)
class Normalization:
    graph: Graph
    forwarded: tuple[ForwardedBlock, ...]


def _resolve_forwarding(candidates: dict[int, int]) -> dict[int, int]:
    """Find the surviving target of each acyclic forwarding chain."""
    destinations: dict[int, int | None] = {}
    for start in candidates:
        path = []
        visiting = set()
        label = start
        while label in candidates and label not in destinations and label not in visiting:
            path.append(label)
            visiting.add(label)
            label = candidates[label]
        # Preserve cycles and their incoming chains. These have no terminal
        # surviving target to forward to.
        destination = None if label in visiting else destinations.get(label, label)
        destinations.update((member, destination) for member in path)
    return {
        label: target for label, target in destinations.items() if target is not None
    }


def normalize(graph: Graph) -> Normalization:
    """Remove transparent forwarding blocks and preserve edge provenance."""
    anchors = graph.anchors | {graph.entry}
    anchors |= {
        edge.target
        for block in graph.blocks
        for edge in block.successors
        if edge.kind in (EdgeKind.INDIRECT, EdgeKind.EXCEPTION)
    }
    candidates = {
        block.label: block.successors[0].target
        for block in graph.blocks
        if block.label not in anchors
        and len(block.successors) == 1
        and block.successors[0].kind in (EdgeKind.JUMP, EdgeKind.FALLTHROUGH)
        and all(mnemonic == "nop" for mnemonic in block.mnemonics)
    }
    destinations = _resolve_forwarding(candidates)
    if not destinations:
        return Normalization(graph, ())

    blocks = []
    forwarded = []
    for block in graph.blocks:
        if block.label in destinations:
            forwarded.append(ForwardedBlock(block, destinations[block.label]))
            continue
        successors = tuple(
            replace(edge, target=destinations[edge.target])
            if edge.target in destinations
            else edge
            for edge in block.successors
        )
        blocks.append(replace(block, successors=successors))
    return Normalization(replace(graph, blocks=tuple(blocks)), tuple(forwarded))
