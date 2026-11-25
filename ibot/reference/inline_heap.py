"""Offline model of the inliner's block queue in Intel 1.0.10072.1125."""

from collections.abc import Iterable, Mapping

from .control_flow import UNKNOWN_COUNT


class InlineBlockHeap:
    """Schedule blocks from layout order using live unsigned 64-bit counts.

    Missing counts and the all-ones sentinel compare as zero. The caller owns
    the counts and can update them between operations. Updating a count does
    not rebuild the heap or move an entry until an operation compares it.
    """

    def __init__(self, layout: Iterable[int], counts: Mapping[int, int | None]):
        self._blocks = list(layout)
        self._counts = counts
        for index in range(len(self._blocks) // 2 - 1, -1, -1):
            self._adjust(index, self._blocks[index])

    def __len__(self) -> int:
        return len(self._blocks)

    @property
    def slots(self) -> tuple[int, ...]:
        return tuple(self._blocks)

    def push(self, block: int) -> None:
        self._blocks.append(block)
        self._sift_up(len(self._blocks) - 1, 0, block)

    def pop(self) -> int:
        first = self._blocks[0]
        last = self._blocks.pop()
        if self._blocks:
            self._adjust(0, last)
        return first

    def _priority(self, block: int) -> int:
        count = self._counts.get(block)
        return 0 if count is None or count == UNKNOWN_COUNT else count

    def _adjust(self, top: int, block: int) -> None:
        hole = top
        child = 2 * hole + 1
        while child < len(self._blocks):
            right = child + 1
            if (
                right < len(self._blocks)
                and self._priority(self._blocks[right]) >= self._priority(self._blocks[child])
            ):
                child = right
            self._blocks[hole] = self._blocks[child]
            hole = child
            child = 2 * hole + 1
        self._sift_up(hole, top, block)

    def _sift_up(self, hole: int, top: int, block: int) -> None:
        while hole > top:
            parent = (hole - 1) // 2
            if self._priority(self._blocks[parent]) >= self._priority(block):
                break
            self._blocks[hole] = self._blocks[parent]
            hole = parent
        self._blocks[hole] = block
