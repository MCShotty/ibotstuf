"""Models for profile-driven de-vectorization of decoded control flow."""

from collections.abc import Sequence


DEFAULT_BLOCK_THRESHOLD = 10_000


def one_sided_branch_index(
    samples: int,
    conditional_instructions: Sequence[bool],
    edge_counts: tuple[int, int],
    threshold: int = DEFAULT_BLOCK_THRESHOLD,
) -> int | None:
    """Find the first conditional instruction with exactly one nonzero edge count."""
    first, second = edge_counts
    if samples < threshold or bool(first) == bool(second):
        return None
    return next((index for index, conditional in enumerate(conditional_instructions) if conditional), None)
