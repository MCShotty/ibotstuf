"""Reference rules for Intel's x86 hot and cold function splitting."""

from bisect import bisect_right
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


SPLIT_RANDOM_MODULUS = (1 << 31) - 1
SPLIT_RANDOM_BITS = 30


class _SplitRandom:
    def __init__(self, seed: int):
        self.state = (seed & 0xFFFFFFFF) % SPLIT_RANDOM_MODULUS or 1

    def draw(self, bits: int) -> int:
        sample = 0
        for _ in range(0, bits, SPLIT_RANDOM_BITS):
            while True:
                self.state = (self.state * 16807) % SPLIT_RANDOM_MODULUS
                if self.state <= 1 << SPLIT_RANDOM_BITS:
                    break
            sample = (sample << SPLIT_RANDOM_BITS) | (self.state - 1)
        return sample

    def interval(self, low: int, high: int) -> int:
        count = high - low + 1
        bits = SPLIT_RANDOM_BITS
        while 1 << bits < count:
            bits += SPLIT_RANDOM_BITS
        mask = (1 << bits) - 1
        threshold = (1 << bits) % count
        while True:
            product = self.draw(bits) * count
            if product & mask >= threshold:
                return low + (product >> bits)

    def shuffle_index(self, count: int) -> int:
        bits = SPLIT_RANDOM_BITS
        while 1 << bits < count:
            bits += SPLIT_RANDOM_BITS
        limit = ((1 << bits) // count) * count
        while True:
            sample = self.draw(bits)
            if sample < limit:
                return sample % count


def assign_random_fragments(strategy: str, existing: Sequence[int], seed: int) -> tuple[tuple[int, ...], int]:
    """Assign the experimental x86 fragment labels and return the resulting engine state."""
    engine = _SplitRandom(seed)
    count = len(existing)
    if not count:
        return (), engine.state
    if strategy == "random2":
        cut = engine.interval(1, max(1, count - 1))
        labels = tuple(existing[:cut]) + (1,) * (count - cut)
    elif strategy == "randomN":
        cuts = list(range(1, count))
        cut_count = engine.interval(min(1, len(cuts)), len(cuts))
        for i in range(1, len(cuts)):
            j = engine.shuffle_index(i + 1)
            cuts[i], cuts[j] = cuts[j], cuts[i]
        selected = sorted(cuts[:cut_count])
        labels = tuple(bisect_right(selected, i) for i in range(count))
    else:
        raise ValueError(f"Unknown random splitting strategy {strategy!r}")
    return labels, engine.state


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
