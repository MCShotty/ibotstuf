"""Build vectorizer interference from live intervals and order virtual register groups."""

from collections.abc import Collection, Mapping, Sequence

from .msvc_sort import msvc_sort
from .vector_register_coloring import RegisterConstraints


LiveRanges = Mapping[int, Sequence[tuple[int, int]]]
VIRTUAL_BASE = 400


def _overlaps(left, right):
    i = j = 0
    while i < len(left) and j < len(right):
        if left[i][1] < right[j][0]:
            i += 1
        elif right[j][1] < left[i][0]:
            j += 1
        else:
            return True
    return False


def initial_register_constraints(live: LiveRanges, integer_physical: Collection[int]) -> dict[int, RegisterConstraints]:
    """Build the first graph using inclusive live intervals in native position units."""
    intervals = {r: sorted(rows) for r, rows in live.items()}
    result = {}
    for virtual, ranges in intervals.items():
        if virtual < VIRTUAL_BASE:
            continue
        integer = virtual & 3 == 0
        physical, neighbors = set(), set()
        for other, other_ranges in intervals.items():
            if other == virtual or not _overlaps(ranges, other_ranges):
                continue
            if other < VIRTUAL_BASE:
                if (other in integer_physical) == integer:
                    physical.add(other)
            elif (other & 3 == 0) == integer:
                neighbors.add(other)
        excluded = frozenset(physical)
        result[virtual] = RegisterConstraints(excluded, excluded, frozenset(neighbors))
    return result


def register_allocation_order(live: LiveRanges, constraints: Mapping[int, RegisterConstraints],
                              class_capacity: int = 16) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Order integer and SIMD virtuals independently using live intervals and register pressure."""
    # The original uses a 64-bit unsigned subtraction for remaining capacity.
    facts = {v: (len(live[v]), len(c.neighbors), len(c.first_exclusions),
                 (class_capacity - len(c.first_exclusions)) & 0xFFFF_FFFF_FFFF_FFFF) for v, c in constraints.items()}

    def precedes(a, b):
        spans_a, degree_a, excluded_a, free_a = facts[a]
        spans_b, degree_b, excluded_b, free_b = facts[b]
        if spans_a != spans_b:
            return spans_a > spans_b
        tight_a, tight_b = free_a <= degree_a, free_b <= degree_b
        if tight_a != tight_b:
            return tight_a
        if tight_a:
            if excluded_a < excluded_b:
                return False
            if degree_a != degree_b:
                return degree_a > degree_b
            if free_a != free_b:
                return free_a < free_b
        return a < b

    integers = sorted(v for v in constraints if v & 3 == 0)
    vectors = sorted(v for v in constraints if v & 3)
    msvc_sort(integers, precedes)
    msvc_sort(vectors, precedes)
    return tuple(integers), tuple(vectors)


small_register_order = register_allocation_order
