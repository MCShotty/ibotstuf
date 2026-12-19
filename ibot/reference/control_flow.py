"""Offline control-flow passes for the iBOT reconstruction."""

from collections import deque
from dataclasses import dataclass, replace
from enum import StrEnum


UNKNOWN_COUNT = (1 << 64) - 1


class EdgeKind(StrEnum):
    FALLTHROUGH = "fallthrough"
    JUMP = "jump"
    TAKEN = "taken"
    INDIRECT = "indirect"
    EXCEPTION = "exception"


@dataclass(frozen=True, slots=True)
class Edge:
    """Profile words as decoded. None represents a missing profile field."""

    target: int
    kind: EdgeKind
    samples: int | None = None
    misses: int | None = None


@dataclass(frozen=True, slots=True)
class Block:
    label: int
    mnemonics: tuple[str, ...] = ()
    successors: tuple[Edge, ...] = ()
    dynamic_branch: bool = False


@dataclass(frozen=True, slots=True)
class Graph:
    """An ordered graph with logical edges and decoded block bodies.

    Mnemonics are lowercase and exclude terminators represented by successors.
    Supply anchors for alternate entry points, address-taken labels and metadata
    boundaries. Exception edge targets are implicit anchors. Normalization
    visits this block order and derives predecessor order from the outgoing
    edges. Mark branches that can change at runtime with dynamic_branch.
    Edges are logical and the emitter handles physical adjacency.
    """

    entry: int
    blocks: tuple[Block, ...]
    anchors: frozenset[int] = frozenset()
    preserve_nops: bool = False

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
                if edge.samples is not None and edge.samples > UNKNOWN_COUNT:
                    raise ValueError(f"sample count outside uint64 at block {block.label}")
                if edge.misses is not None and not 0 <= edge.misses <= UNKNOWN_COUNT:
                    raise ValueError(f"miss count outside uint64 at block {block.label}")


@dataclass(frozen=True, slots=True)
class ForwardedBlock:
    original: Block
    destination: int


@dataclass(frozen=True, slots=True)
class Normalization:
    graph: Graph
    forwarded: tuple[ForwardedBlock, ...]
    pruned_dangling: tuple[Block, ...] = ()
    redirected_edges: int = 0


def remove_nops(graph: Graph) -> Graph:
    """Remove decoded NOPs when the function allows it."""
    if graph.preserve_nops:
        return graph
    blocks = tuple(
        replace(block, mnemonics=tuple(op for op in block.mnemonics if op != "nop"))
        if "nop" in block.mnemonics else block
        for block in graph.blocks
    )
    return replace(graph, blocks=blocks) if blocks != graph.blocks else graph


def repair_duplicate_branches(graph: Graph) -> Graph:
    """Collapse ordinary conditional branches whose two outcomes coincide."""
    blocks = []
    for block in graph.blocks:
        if block.dynamic_branch or len(block.successors) != 2:
            blocks.append(block)
            continue
        first, second = block.successors
        if first.target != second.target or {first.kind, second.kind} != {
            EdgeKind.TAKEN, EdgeKind.FALLTHROUGH,
        }:
            blocks.append(block)
            continue

        left, right = first.samples, second.samples
        if left == UNKNOWN_COUNT or right == UNKNOWN_COUNT:
            count = UNKNOWN_COUNT
        elif left is None or right is None:
            count = None
        else:
            count = (left + right) & UNKNOWN_COUNT
        successor = Edge(first.target, EdgeKind.JUMP, samples=count, misses=0)
        blocks.append(replace(block, successors=(successor,)))
    updated = tuple(blocks)
    return replace(graph, blocks=updated) if updated != graph.blocks else graph


def normalize(graph: Graph) -> Normalization:
    """Forward empty blocks in the supplied block order, then repair duplicate branches."""
    anchors = graph.anchors | {graph.entry}
    anchors |= {
        edge.target
        for block in graph.blocks
        for edge in block.successors
        if edge.kind == EdgeKind.EXCEPTION
    }
    indirect = {
        block.label
        for block in graph.blocks
        if any(edge.kind == EdgeKind.INDIRECT for edge in block.successors)
    }
    outgoing = {block.label: list(block.successors) for block in graph.blocks}
    incoming = {block.label: deque() for block in graph.blocks}
    for block in graph.blocks:
        for index, edge in enumerate(block.successors):
            incoming[edge.target].append((block.label, index))

    removed = {}
    redirected = 0
    dangling = set()
    for block in graph.blocks:
        label = block.label
        if label in anchors or block.mnemonics or block.dynamic_branch:
            continue
        edges = outgoing[label]
        predecessors = incoming[label]
        if not edges:
            if not predecessors:
                dangling.add(label)
            continue
        if len(edges) != 1 or edges[0].kind not in (EdgeKind.JUMP, EdgeKind.FALLTHROUGH):
            continue

        destination = edges[0].target
        if destination == label:
            continue
        while predecessors:
            source, index = predecessors[0]
            if source == destination or source in indirect:
                break
            edge = outgoing[source][index]
            outgoing[source][index] = replace(edge, target=destination)
            incoming[destination].append(predecessors.popleft())
            redirected += 1
        if not predecessors:
            incoming[destination].remove((label, 0))
            removed[label] = destination

    # Report the surviving destination even when the immediate target was
    # itself removed later in the scan.
    destinations = {}
    for label, destination in reversed(removed.items()):
        destinations[label] = destinations.get(destination, destination)
    blocks = tuple(
        replace(block, successors=tuple(outgoing[block.label]))
        for block in graph.blocks
        if block.label not in removed and block.label not in dangling
    )
    forwarded = tuple(
        ForwardedBlock(block, destinations[block.label])
        for block in graph.blocks if block.label in destinations
    )
    pruned = tuple(block for block in graph.blocks if block.label in dangling)
    return Normalization(
        repair_duplicate_branches(replace(graph, blocks=blocks)), forwarded, pruned, redirected,
    )
