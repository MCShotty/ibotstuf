"""Profile and size rules for Intel's basic-block alignment pass."""

from collections.abc import Sequence
from typing import NamedTuple

from .control_flow import UNKNOWN_COUNT


class AlignmentOptions(NamedTuple):
    boundary: int = 16
    min_size: int = 0
    frequency_percent: int = 1000
    fallthrough_factor: int = 10


class AlignmentBlock(NamedTuple):
    count: int
    instruction_sizes: tuple[int, ...]
    preceding_edge: int | None = None


def select_block_alignments(
    blocks: Sequence[AlignmentBlock], function_count: int, quality: float, has_cfg: bool,
    options: AlignmentOptions = AlignmentOptions(),
) -> tuple[tuple[int, int] | None, ...]:
    """Return each selected boundary and padding budget in layout order."""
    if function_count == UNKNOWN_COUNT or quality != 1.0 or not has_cfg:
        return (None,) * len(blocks)

    threshold = ((max(1, function_count) * options.frequency_percent) & UNKNOWN_COUNT) // 100
    selected = []
    preceding_has_instructions = False
    for count, sizes, preceding_edge in blocks:
        count = 0 if count == UNKNOWN_COUNT else count
        incoming = preceding_edge if preceding_has_instructions else None
        preceding_has_instructions = bool(sizes)
        if not sizes or count <= threshold:
            selected.append(None)
            continue
        if incoming and count < ((incoming * options.fallthrough_factor) & UNKNOWN_COUNT):
            selected.append(None)
            continue
        size = sum(sizes) & UNKNOWN_COUNT
        if size < options.min_size:
            selected.append(None)
            continue
        padding = min(size, (options.boundary - 1) & 0xFFFFFFFF)
        selected.append((options.boundary, padding))
    return tuple(selected)
