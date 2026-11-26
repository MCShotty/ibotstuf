"""Reference rules for Intel's default cold-block splitting strategy."""

from collections.abc import Sequence

from .control_flow import UNKNOWN_COUNT


def cold_split_profile_eligible(samples: int, quality: float, block_counts: Sequence[int]) -> bool:
    return samples != UNKNOWN_COUNT and quality == 1.0 and UNKNOWN_COUNT not in block_counts and any(block_counts)


def cold_split_fragments(counts: Sequence[int], splittable: Sequence[bool], existing: Sequence[int]) -> tuple[int, ...]:
    fragments = list(existing)
    for index, (count, allowed, _) in enumerate(zip(counts, splittable, existing, strict=True)):
        if index == 0 or not allowed:
            fragments[index] = 0
        elif count == 0:
            fragments[index] = 1
    for i in range(len(fragments) - 2, -1, -1):
        fragments[i] = min(fragments[i], fragments[i + 1])
    compact = {fragment: index for index, fragment in enumerate(dict.fromkeys(fragments))}
    return tuple(compact[fragment] for fragment in fragments)


def cold_split_size_improves(original_hot: int, proposed_hot: int, alignment: int, threshold: int) -> bool:
    before = 0 if original_hot == 0 else 1 + (original_hot - 1) // alignment
    after = 0 if proposed_hot == 0 else 1 + (proposed_hot - 1) // alignment
    aligned_before = (before * alignment) & UNKNOWN_COUNT
    required = (after * alignment + threshold) & UNKNOWN_COUNT
    return aligned_before > required
