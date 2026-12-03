"""In-place MSVC sorting shared by layout and vector register allocation."""

from collections.abc import Callable
from typing import TypeVar


_T = TypeVar("_T")


def _median_partition(rows: list[_T], first: int, last: int, before: Callable[[_T, _T], bool]) -> tuple[int, int]:
    def median(a: int, b: int, c: int) -> None:
        if before(rows[b], rows[a]):
            rows[a], rows[b] = rows[b], rows[a]
        if before(rows[c], rows[b]):
            rows[b], rows[c] = rows[c], rows[b]
            if before(rows[b], rows[a]):
                rows[a], rows[b] = rows[b], rows[a]

    middle = (first + last) // 2
    if last - first > 41:
        step = (last - first) // 8
        median(first, first + step, first + 2 * step)
        median(middle - step, middle, middle + step)
        median(last - 1 - 2 * step, last - 1 - step, last - 1)
        median(first + step, middle, last - 1 - step)
    else:
        median(first, middle, last - 1)

    equal_first, equal_last = middle, middle + 1
    while equal_first > first:
        left, pivot = rows[equal_first - 1], rows[equal_first]
        if before(left, pivot) or before(pivot, left):
            break
        equal_first -= 1
    while equal_last < last:
        right, pivot = rows[equal_last], rows[equal_first]
        if before(right, pivot) or before(pivot, right):
            break
        equal_last += 1

    low, high = equal_first, equal_last
    while low > first or high < last:
        while high < last:
            right, pivot = rows[high], rows[equal_first]
            if not before(pivot, right):
                if before(right, pivot):
                    break
                rows[equal_last], rows[high] = rows[high], rows[equal_last]
                equal_last += 1
            high += 1
        while low > first:
            left, pivot = rows[low - 1], rows[equal_first]
            if not before(left, pivot):
                if before(pivot, left):
                    break
                equal_first -= 1
                rows[equal_first], rows[low - 1] = rows[low - 1], rows[equal_first]
            low -= 1
        if low == first and high == last:
            break
        if low == first:
            if equal_last != high:
                rows[equal_first], rows[equal_last] = rows[equal_last], rows[equal_first]
            equal_last += 1
            rows[equal_first], rows[high] = rows[high], rows[equal_first]
            equal_first += 1
            high += 1
        elif high == last:
            low -= 1
            equal_first -= 1
            rows[low], rows[equal_first] = rows[equal_first], rows[low]
            equal_last -= 1
            rows[equal_first], rows[equal_last] = rows[equal_last], rows[equal_first]
        else:
            low -= 1
            rows[low], rows[high] = rows[high], rows[low]
            high += 1
    return equal_first, equal_last


def _heap_sort(rows: list[_T], first: int, last: int, before: Callable[[_T, _T], bool]) -> None:
    def place(start: int, length: int, value: _T) -> None:
        hole = start
        while hole * 2 + 1 < length:
            child = hole * 2 + 1
            if child + 1 < length and not before(rows[first + child + 1], rows[first + child]):
                child += 1
            rows[first + hole] = rows[first + child]
            hole = child
        while hole > start:
            parent = (hole - 1) // 2
            if not before(rows[first + parent], value):
                break
            rows[first + hole] = rows[first + parent]
            hole = parent
        rows[first + hole] = value

    count = last - first
    for node in range(count // 2 - 1, -1, -1):
        place(node, count, rows[first + node])
    for tail in range(last - 1, first, -1):
        value, rows[tail] = rows[tail], rows[first]
        place(0, tail - first, value)


def msvc_sort(rows: list[_T], before: Callable[[_T, _T], bool]) -> None:
    """Sort in place using the partition, insertion and heap paths in the pinned MSVC binary."""
    pending = [(0, len(rows), len(rows))]
    while pending:
        first, last, budget = pending.pop()
        if last - first <= 32:
            for index in range(first + 1, last):
                value = rows[index]
                target = index
                if before(value, rows[first]):
                    target = first
                else:
                    while target > first and before(value, rows[target - 1]):
                        target -= 1
                rows[target + 1:index + 1] = rows[target:index]
                rows[target] = value
        elif budget == 0:
            _heap_sort(rows, first, last, before)
        else:
            lower, upper = _median_partition(rows, first, last, before)
            budget = (budget >> 1) + (budget >> 2)
            pending.extend(((first, lower, budget), (upper, last, budget)))
