"""Reference analysis for natural loops and their profile counts."""

from collections.abc import Mapping
from dataclasses import dataclass

from .control_flow import UNKNOWN_COUNT, Graph


@dataclass(frozen=True, slots=True)
class NaturalLoop:
    blocks: tuple[int, ...]
    children: tuple["NaturalLoop", ...]
    counts: tuple[int, int, int]


@dataclass(frozen=True, slots=True)
class LoopAnalysis:
    dominators: tuple[tuple[int, int | None], ...]
    roots: tuple[NaturalLoop, ...]
    membership: tuple[tuple[int, int], ...]


def _postorder(graph, successors):
    order = []
    seen = {graph.entry}
    stack = [(graph.entry, iter(successors[graph.entry]))]
    while stack:
        label, outgoing = stack[-1]
        target = next(outgoing, None)
        if target is None:
            order.append(label)
            stack.pop()
        elif target not in seen:
            seen.add(target)
            stack.append((target, iter(successors[target])))
    return tuple(order)


def _dominator_parents(entry, postorder, incoming):
    rank = {label: index for index, label in enumerate(reversed(postorder))}
    parents = {entry: entry}
    while True:
        changed = False
        for block in reversed(postorder[:-1]):
            known = [pred for pred in incoming[block] if pred in parents]
            if not known:
                continue
            parent = known[0]
            for pred in known[1:]:
                while pred != parent:
                    if rank[pred] > rank[parent]:
                        pred = parents[pred]
                    else:
                        parent = parents[parent]
            if parents.get(block) != parent:
                parents[block] = parent
                changed = True
        if not changed:
            return parents


def _counts(header, members, blocks, block_counts, profiled):
    if not profiled:
        return (UNKNOWN_COUNT,) * 3
    backedges = exits = 0
    for member in members:
        for edge in blocks[member].successors:
            count = UNKNOWN_COUNT if edge.samples is None else edge.samples
            if edge.target == header:
                backedges += count
            elif edge.target not in members:
                exits += count
    return backedges & UNKNOWN_COUNT, (block_counts[header] - backedges) & UNKNOWN_COUNT, exits & UNKNOWN_COUNT


def analyze_natural_loops(
    graph: Graph,
    block_counts: Mapping[int, int],
    function_count: int,
    profile_quality: float,
) -> LoopAnalysis:
    """Find reachable natural loops from the function's entry and summarize their profiles."""
    blocks = {block.label: block for block in graph.blocks}
    successors = {label: tuple(edge.target for edge in block.successors) for label, block in blocks.items()}
    postorder = _postorder(graph, successors)
    incoming: dict[int, list[int]] = {label: [] for label in postorder}
    for source in postorder:
        for target in successors[source]:
            incoming[target].append(source)
    parents = _dominator_parents(graph.entry, postorder, incoming)
    backedges: dict[int, set[int]] = {}
    for source in postorder:
        ancestors = {source}
        candidate = source
        while candidate != graph.entry:
            candidate = parents[candidate]
            ancestors.add(candidate)
        for header in successors[source]:
            if header in ancestors:
                backedges.setdefault(header, set()).add(source)
    members = {}
    for header, latches in backedges.items():
        loop = {header}
        pending = list(latches)
        while pending:
            block = pending.pop()
            if block not in loop:
                loop.add(block)
                pending.extend(incoming[block])
        members[header] = loop

    enclosing = {header: min((other for other in members if loop < members[other]),
                             key=lambda other: len(members[other]), default=None) for header, loop in members.items()}
    profiled = function_count != UNKNOWN_COUNT and profile_quality == 1.0

    def describe(header):
        contained = members[header]
        children = tuple(describe(other) for other in reversed(postorder) if enclosing.get(other) == header)
        body = (header, *(label for label in reversed(postorder) if label != header and label in contained))
        return NaturalLoop(body, children, _counts(header, contained, blocks, block_counts, profiled))

    roots = tuple(describe(header) for header in postorder if header in members and enclosing[header] is None)
    membership = {}
    for header in sorted(members, key=lambda label: -len(members[label])):
        membership.update(dict.fromkeys(members[header], header))
    parents[graph.entry] = None
    return LoopAnalysis(tuple(sorted(parents.items())), roots, tuple(sorted(membership.items())))
