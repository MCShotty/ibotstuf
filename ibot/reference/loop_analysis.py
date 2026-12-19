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


def _postorder(entry, successors):
    order = []
    seen = {entry}
    stack = [(entry, iter(successors[entry]))]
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


def _last_reached(start, neighbors, seen, exclude=frozenset()):
    pending = [start]
    last = None
    while pending:
        label = pending.pop()
        if label not in seen and label not in exclude:
            last = label
            seen.add(label)
            pending.extend(neighbors[label])
    return last


def block_postdominators(blocks):
    """Return each owned block's immediate postdominator, using None for the virtual exit."""
    successors = {b.label: [e.target for e in b.successors] for b in blocks}
    predecessors = {label: [] for label in successors}
    for source, edges in successors.items():
        for target in edges:
            predecessors[target].append(source)

    roots = [label for label, edges in successors.items() if not edges]
    covered = set()
    for root in roots:
        _last_reached(root, predecessors, covered)

    if len(covered) != len(successors):
        # For blocks without a path to a return, Intel's forward DFS visits
        # later owned successors first, independent of the conditional edge order.
        ordinal = {label: i for i, label in enumerate(successors)}
        forward = {label: sorted(edges, key=ordinal.__getitem__) for label, edges in successors.items()}
        extra = []
        for label in successors:
            if label not in covered:
                root = _last_reached(label, forward, set(), covered)
                extra.append(root)
                _last_reached(root, predecessors, covered)
        roots.extend(extra)
        for root in extra:
            reachable = set()
            _last_reached(root, successors, reachable)
            reachable.remove(root)
            if reachable.intersection(roots):
                roots.remove(root)

    virtual_exit = object()
    predecessors[virtual_exit] = roots
    for root in roots:
        successors[root].append(virtual_exit)
    order = _postorder(virtual_exit, predecessors)
    parents = _dominator_parents(virtual_exit, order, successors)
    return {label: None if parent is virtual_exit else parent
            for label, parent in parents.items() if label is not virtual_exit}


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
    *,
    dominator_parents: Mapping[int, int | None] | None = None,
) -> LoopAnalysis:
    """Find natural loops for the current edges using fresh or previously constructed dominators."""
    blocks = {block.label: block for block in graph.blocks}
    successors = {label: tuple(edge.target for edge in block.successors) for label, block in blocks.items()}
    postorder = _postorder(graph.entry, successors)
    incoming: dict[int, list[int]] = {label: [] for label in postorder}
    for source in postorder:
        for target in successors[source]:
            incoming[target].append(source)
    if dominator_parents is None:
        parents = _dominator_parents(graph.entry, postorder, incoming)
    else:
        parents = dict(dominator_parents)
        if graph.entry not in parents:
            raise ValueError("The cached dominator tree requires the function entry")
        parents[graph.entry] = graph.entry
    backedges: dict[int, set[int]] = {}
    for source in postorder:
        if source not in parents:
            continue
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
            if block not in loop and block in parents:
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
