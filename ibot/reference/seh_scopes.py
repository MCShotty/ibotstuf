"""Place AMD64 SEH scope-table entries after basic-block layout."""

from bisect import bisect_left
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import NamedTuple


class Scope(NamedTuple):
    begin: int
    end: int
    action: int
    landing: int


class PlacedBlock(NamedTuple):
    label: int
    begin: int
    end: int


class PartialScopeOverlap(ValueError):
    """The SEH writer reached its nesting assertion on adjacent output rows."""

    def __init__(self, previous: tuple[int, int], current: tuple[int, int]):
        self.previous, self.current = previous, current
        super().__init__(f"Partially overlapping SEH ranges {previous} and {current}")


def place_seh_scopes(scopes: Sequence[Scope], source_labels: Sequence[int],
                     fragments: Sequence[Sequence[PlacedBlock]], filters: Mapping[int, int]) -> tuple[Scope, ...]:
    """Convert source-relative scopes to output RVAs using each landing pad's protected blocks."""
    if tuple(sorted(set(source_labels))) != tuple(source_labels):
        raise ValueError("Source labels must be unique and in instruction order")
    indices = {label: i for i, label in enumerate(source_labels)}
    positions = {block.label: block.begin for fragment in fragments for block in fragment}
    members = defaultdict(set)
    pads = []
    for scope in scopes:
        first = indices[scope.begin]
        last = bisect_left(source_labels, scope.end)
        if last >= len(source_labels) or first > last:
            raise ValueError("Scope boundaries must lie in the source function")
        pad = scope.landing or source_labels[last]
        pads.append(pad)
        members[pad].update(source_labels[first:last])

    spans = []
    for scope, pad in zip(scopes, pads, strict=True):
        landing = positions[scope.landing] if scope.landing else 0
        for fragment in fragments:
            run = None
            for block in fragment:
                if block.label in members[pad]:
                    if run is None:
                        run = block.begin
                    end = block.end
                elif run is not None:
                    spans.append(Scope(run, end, scope.action, landing))
                    run = None
            if run is not None:
                spans.append(Scope(run, end, scope.action, landing))

    spans.sort(key=lambda span: (span.end, -span.begin))
    result = []
    previous = None
    for span in spans:
        key = span.begin, span.end, span.action
        if key != previous:
            action = 1 if span.action == 1 else filters[span.action]
            result.append(Scope(span.begin, span.end, action, span.landing))
        previous = key
    for left, right in zip(result, result[1:]):
        if left.begin < right.begin < left.end:
            raise PartialScopeOverlap((left.begin, left.end), (right.begin, right.end))
    return tuple(result)
