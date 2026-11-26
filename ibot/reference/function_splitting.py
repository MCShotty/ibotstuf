"""Reference rules for Intel's x86 hot and cold function splitting."""

from collections.abc import Sequence

from .control_flow import UNKNOWN_COUNT


def cold_split_profile_eligible(samples: int, quality: float, block_counts: Sequence[int]) -> bool:
    return samples != UNKNOWN_COUNT and quality == 1.0 and UNKNOWN_COUNT not in block_counts and any(block_counts)


def cold_split_fragments(counts: Sequence[int], splittable: Sequence[bool], existing: Sequence[int]) -> tuple[int, ...]:
    return order_cold_split(counts, splittable, existing)[1]


def order_cold_split(
    counts: Sequence[int], splittable: Sequence[bool], existing: Sequence[int], *, sort_from: int | None = None,
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Return the block order and compact fragment numbers of a proposed split."""
    fragments = list(existing)
    for index, (count, allowed, _) in enumerate(zip(counts, splittable, existing, strict=True)):
        if index == 0 or not allowed:
            fragments[index] = 0
        elif count == 0:
            fragments[index] = 1
    order = list(range(len(fragments)))
    if sort_from is not None:
        order[sort_from:] = sorted(order[sort_from:], key=fragments.__getitem__)
        fragments = [fragments[block] for block in order]
    for i in range(len(fragments) - 2, -1, -1):
        fragments[i] = min(fragments[i], fragments[i + 1])
    compact = {fragment: index for index, fragment in enumerate(dict.fromkeys(fragments))}
    return tuple(order), tuple(compact[fragment] for fragment in fragments)


def cold_split_size_improves(original_hot: int, proposed_hot: int, alignment: int, threshold: int) -> bool:
    before = 0 if original_hot == 0 else 1 + (original_hot - 1) // alignment
    after = 0 if proposed_hot == 0 else 1 + (proposed_hot - 1) // alignment
    aligned_before = (before * alignment) & UNKNOWN_COUNT
    required = (after * alignment + threshold) & UNKNOWN_COUNT
    return aligned_before > required


def fragment_emission_offsets(
    blocks: Sequence[tuple[int, int, int]], *, align: bool, prefix_size: int = 0,
) -> tuple[int, tuple[int, ...]]:
    """Return fragment size and label positions from encoded block sizes and alignment limits."""
    positions = []
    offset = prefix_size
    for size, alignment, maximum_padding in blocks:
        if align and alignment > 1:
            boundary = 1 << (alignment.bit_length() - 1)
            padding = (-offset) % boundary
            if padding <= (maximum_padding or boundary):
                offset += padding
        positions.append(offset)
        offset += size
    return offset, tuple(positions)


def measure_function_fragments(
    labels: Sequence[tuple[int, int, Sequence[int]]],
) -> tuple[int, int, tuple[tuple[tuple[int, int], ...], ...]]:
    lengths = tuple((end - begin) & UNKNOWN_COUNT for begin, end, _ in labels)
    mask32 = (1 << 32) - 1
    blocks = tuple(tuple((start & mask32, end & mask32) for start, end in zip(offsets, (*offsets[1:], length)))
                   for (_, _, offsets), length in zip(labels, lengths, strict=True))
    return lengths[0], sum(lengths[1:]) & UNKNOWN_COUNT, blocks
