"""Bind recorded unknown indirect jumps to candidate offsets in one function."""

from collections.abc import Iterable


def bind_unknown_jump_edges(
    existing: Iterable[tuple[int, int]],
    jump_offsets: Iterable[int],
    candidate_offsets: Iterable[int],
    function_size: int,
    *,
    strict: bool = False,
) -> tuple[tuple[int, int], ...]:
    """Append Intel's ordered offset pairs. Source sets contain unsigned 64-bit offsets."""
    edges = list(existing)
    if strict:
        targets = sorted(set(candidate_offsets) - {function_size})
        for site in sorted(set(jump_offsets)):
            edges.extend((site & 0xFFFFFFFF, target & 0xFFFFFFFF) for target in targets)
    return tuple(edges)
