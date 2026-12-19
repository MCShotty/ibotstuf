"""Reference rules for Intel's x86 hot and cold function splitting."""

from bisect import bisect_right
from collections.abc import Hashable, Mapping, Sequence
from math import pow
from typing import NamedTuple, TypeVar

from .control_flow import UNKNOWN_COUNT


BlockId = TypeVar("BlockId", bound=Hashable)


def cold_split_profile_eligible(samples: int, quality: float, block_counts: Sequence[int]) -> bool:
    return samples != UNKNOWN_COUNT and quality == 1.0 and UNKNOWN_COUNT not in block_counts and any(block_counts)


def select_split_strategy(enabled: bool, mode: int, order_finalized: bool) -> str | None:
    if not enabled or (order_finalized and mode != 1):
        return None
    if mode == 1:
        return "cdsplit" if order_finalized else "profile2"
    return {0: "profile2", 2: "random2", 3: "randomN", 4: "all"}[mode]


def partition_split_work(weights: Sequence[int], threads: int, batches_per_thread: int) -> tuple[tuple[int, int], ...]:
    """Return worker ranges in function address order, including the final submission."""
    mask32 = 0xFFFFFFFF
    total = sum(weights) & mask32
    if total == 0:
        weights = (1,) * len(weights)
        total = len(weights)
    target = max(1, total // ((threads * batches_per_thread) & mask32))
    batches = []
    start, weight = 0, 0
    for end, function_weight in enumerate(weights, 1):
        weight = (weight + function_weight) & mask32
        if weight >= target:
            batches.append((start, end))
            start, weight = end, 0
    return tuple(batches + [(start, len(weights))])


def cold_split_fragments(counts: Sequence[int], splittable: Sequence[bool], existing: Sequence[int]) -> tuple[int, ...]:
    return order_cold_split(counts, splittable, existing)[1]


def plan_split_exception_bridges(
    fragments: Sequence[int], handlers: Sequence[Sequence[int | None]],
) -> tuple[tuple[tuple[int, int], ...], tuple[tuple[int | None, ...], ...]]:
    """Assign a bridge for each distinct (caller fragment, handler) pair that crosses a fragment."""
    bridges: dict[tuple[int, int], int] = {}
    redirects = []
    for fragment, targets in zip(fragments, handlers, strict=True):
        row = []
        for handler in targets:
            if handler is None or fragments[handler] == fragment:
                row.append(handler)
            else:
                row.append(bridges.setdefault((fragment, handler), len(fragments) + len(bridges)))
        redirects.append(tuple(row))
    return tuple(bridges), tuple(redirects)


def merge_split_exception_bridges(
    layout: Sequence[int], bridge_targets: Sequence[tuple[int, int]],
) -> tuple[int, ...]:
    """Insert each bridge before its handler in the original block order."""
    incoming: dict[int, list[int]] = {}
    for bridge, handler in bridge_targets:
        incoming.setdefault(handler, []).append(bridge)
    merged = []
    for block in layout:
        merged.extend(incoming.get(block, ()))
        merged.append(block)
    return tuple(merged)


def propagate_split_block_states(
    order: Sequence[int], predecessors: Sequence[Sequence[int]], states: Sequence[int],
) -> tuple[int, ...]:
    """Fill uninitialized signed block states from the last initialized predecessor."""
    updated = list(states)

    def visit(block: int, seen: set[int]) -> None:
        if block in seen or updated[block] >= -1:
            return
        seen.add(block)
        inherited = None
        for predecessor in predecessors[block]:
            visit(predecessor, seen)
            if updated[predecessor] >= -1:
                inherited = updated[predecessor]
        if inherited is not None:
            updated[block] = inherited

    if order and updated[order[0]] >= -1:
        for block in order:
            visit(block, set())
    return tuple(updated)


def refresh_split_exception_links(
    order: Sequence[int], predecessors: Sequence[Sequence[int]], valid: Sequence[bool], initialized: Sequence[bool],
    landing_pads: Sequence[Sequence[int]], throwers: Sequence[Sequence[int]],
) -> tuple[tuple[bool, ...], tuple[tuple[int, ...], ...], tuple[tuple[int, ...], ...]]:
    """Refresh landing-pad links for inserted blocks and preserve their original link order."""
    ready = list(initialized)
    pads = [list(row) for row in landing_pads]
    callers = [list(row) for row in throwers]

    def visit(block: int, seen: set[int]) -> None:
        if block in seen or ready[block]:
            return
        seen.add(block)
        inherited = None
        for predecessor in predecessors[block]:
            visit(predecessor, seen)
            if ready[predecessor]:
                inherited = predecessor
        if inherited is not None:
            for caller in callers[inherited]:
                if block not in pads[caller]:
                    pads[caller].append(block)
                if caller not in callers[block]:
                    callers[block].append(caller)
            ready[block] = True

    if order and ready[order[0]]:
        for block in order:
            pads[block] = [pad for pad in pads[block] if valid[pad]]
        for block in order:
            visit(block, set())
    return tuple(ready), tuple(map(tuple, pads)), tuple(map(tuple, callers))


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


class ProfileSplitEstimate(NamedTuple):
    original_size: int
    trial_size: int
    block_ranges: tuple[tuple[int, int], ...]
    initial_jump_score: float = 0.0
    initial_call_score: float = 0.0


def select_profile_split(
    counts: Sequence[int], fragments: Sequence[int], successors: Sequence[Sequence[tuple[int, int]]],
    estimates: Sequence[ProfileSplitEstimate], incoming_calls: Sequence[tuple[int, int]], *,
    jump_power: float = 0.15, call_power: float = 0.05, call_weight: float = 0.95,
) -> tuple[int | None, tuple[tuple[int, float], ...]]:
    """Choose the last hot block using per-cut measured size and layout estimates."""
    if len(counts) <= 2:
        return None, ()
    limit = next((index - 1 for index in range(1, len(fragments)) if fragments[index] == 1), len(counts) - 1)
    selected, best_score = limit, 0.0
    scores = []
    for index in range(limit + 1):
        edges = successors[index]
        leading = None
        if len(edges) == 1:
            leading = edges[0][0]
        elif len(edges) == 2 and edges[0][1] != edges[1][1]:
            leading = max(edges, key=lambda edge: edge[1])[0]
        if leading == index + 1:
            continue
        estimate = estimates[index]
        score = 0.0
        if estimate.original_size >= estimate.trial_size:
            jump_score = estimate.initial_jump_score
            for source, (count, outgoing) in enumerate(zip(counts, successors, strict=True)):
                if count in (0, UNKNOWN_COUNT):
                    continue
                for target, edge_count in outgoing:
                    if edge_count:
                        distance = abs(estimate.block_ranges[source][1] - estimate.block_ranges[target][0])
                        jump_score += float(edge_count) / pow(distance + 1, jump_power)
            call_score = estimate.initial_call_score
            if call_weight:
                saved = estimate.original_size - estimate.trial_size
                for offset, frequency in incoming_calls:
                    distance = (offset - saved + 1) & UNKNOWN_COUNT
                    call_score += float(frequency) * call_weight / pow(distance, call_power)
            score = jump_score + call_score
        scores.append((index, score))
        if score > best_score:
            selected, best_score = index, score
    return selected, tuple(scores)


def assign_profile_fragments(counts: Sequence[int], previous: Sequence[int], cut: int | None) -> tuple[int, ...]:
    if cut is None:
        return tuple(previous)
    return tuple(0 if index <= cut else 1 + int(count not in (0, UNKNOWN_COUNT)) for index, count in enumerate(counts))


def profile_caller_distance(
    split_order: int, caller_order: int, callee_order: int, caller_end: int, callee_entry: int, caller_count: int,
) -> tuple[int, int] | None:
    if caller_order < split_order < callee_order or callee_order <= split_order < caller_order:
        count = 0 if caller_count == UNKNOWN_COUNT else caller_count
        return abs(caller_end - callee_entry), count
    return None


def score_profile_outgoing_calls(
    callers: Sequence[tuple[int, int, Sequence[tuple[int, int]]]], last_block_order: int, saved_bytes: int,
    *, call_weight: float = 0.95, call_power: float = 0.05, initial_score: float = 0.0,
) -> float:
    score = initial_score
    if not call_weight:
        return score
    for caller_end, count, callees in callers:
        if count in (0, UNKNOWN_COUNT):
            continue
        for callee_order, callee_entry in callees:
            if callee_order > last_block_order:
                callee_entry = (callee_entry - saved_bytes) & UNKNOWN_COUNT
            distance = abs(callee_entry - caller_end)
            score += float(count) * call_weight / pow(distance + 1, call_power)
    return score


def profile_split_layout_eligible(ordinal: int, samples: int, quality: float, block_count: int) -> bool:
    return ordinal != 0xFFFFFFFF and samples != UNKNOWN_COUNT and quality == 1.0 and block_count > 0


def order_profile_split_functions(entries: Sequence[tuple[int, int]]) -> tuple[int, ...]:
    """Order original function addresses by unsigned layout ordinal, then original address."""
    return tuple(address for address, _ in sorted(entries, key=lambda entry: (entry[1], entry[0])))


def profile_split_block_cache(
    blocks: Sequence[tuple[int, int, int]], *, first_order: int = 0, hot_base: int = 0,
) -> tuple[tuple[tuple[int, int, int], ...], int, int]:
    """Return the order, size, and estimated packed hot position of each block."""
    records = []
    for fragment, start, end in blocks:
        size = (end - start) & 0xFFFFFFFF
        records.append((first_order, size, hot_base))
        first_order = (first_order + 1) & UNKNOWN_COUNT
        if fragment == 0:
            hot_base = (hot_base + size) & UNKNOWN_COUNT
    return tuple(records), first_order, hot_base


def index_profile_split_calls(
    block_orders: Mapping[BlockId, int], block_count: int, calls: Sequence[tuple[BlockId, int, Sequence[BlockId]]],
) -> tuple[tuple[tuple[BlockId, ...], ...], tuple[tuple[BlockId, ...], ...]]:
    """Index resolved call entries by caller and callee block order."""
    incoming: list[list[BlockId]] = [[] for _ in range(block_count)]
    outgoing: list[list[BlockId]] = [[] for _ in range(block_count)]
    orders = dict(block_orders)
    for caller, count, entries in calls:
        if count in (0, UNKNOWN_COUNT):
            continue
        for entry in entries:
            if entry in orders:
                incoming[orders[entry]].append(caller)
                outgoing[orders.setdefault(caller, 0)].append(entry)
    return tuple(map(tuple, incoming)), tuple(map(tuple, outgoing))


def rebase_profile_trial(
    fragments: Sequence[int], block_ranges: Sequence[tuple[int, int]], original_addresses_and_sizes: Sequence[tuple[int, int]],
    cut: int, warm_start: int,
) -> tuple[tuple[int, int], tuple[tuple[int, int], ...]]:
    """Place measured blocks at their estimated hot or warm addresses."""
    mask32 = (1 << 32) - 1
    running = original_addresses_and_sizes[0][0]
    original_end, hot_end = 0, 0
    ranges = list(block_ranges)
    for index, (fragment, (first, last), (original, size)) in enumerate(
        zip(fragments, block_ranges, original_addresses_and_sizes, strict=True),
    ):
        if fragment == 1:
            break
        end = (running + ((last - first) & mask32)) & UNKNOWN_COUNT
        ranges[index] = running & mask32, end & mask32
        original_end = (original + size) & UNKNOWN_COUNT
        running = end
        if index == cut:
            hot_end = end
            running = warm_start
    return (original_end, hot_end), tuple(ranges)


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
