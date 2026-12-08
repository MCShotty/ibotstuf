"""Offline target selection for indirect promotion in Intel 1.0.10072.1125."""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from itertools import islice

from .control_flow import UNKNOWN_COUNT
from .x86_shortening import shorten_opcode


# The ordered LLVM GR64 class returned by this Intel build, including its extended registers.
JUMP_TABLE_SCRATCH_REGISTERS = (51, 54, 56, 60, 55, 119, 120, 121, 122, *range(292, 308), 53, 125, 126, 123, 124, 52)


@dataclass(frozen=True, slots=True)
class PromotionOptions:
    """Initialized target-selection options for ordinary calls and indexed switch guards."""
    site_percentage: int = 99
    minimum_block_count: int = 100
    general_limit: int = 3
    call_limit: int = 0
    jump_table_limit: int = 0
    call_total_percent: int = 30
    call_remaining_percent: int = 50
    jump_table_total_percent: int = 5
    jump_table_remaining_percent: int = 30
    minimum_miss_percent: int = 0
    use_mispredicts: bool = False


@dataclass(frozen=True, slots=True)
class TargetProfile:
    count: int
    misses: int
    indices: int = 0


@dataclass(frozen=True, slots=True)
class CallProfileEntry:
    symbol: int
    address: int
    count: int
    misses: int


def hardware_call_profile(
    outgoing: Mapping[int, tuple[int, int]], symbols: Mapping[int, int],
) -> tuple[CallProfileEntry, ...]:
    """Attach each target in hardware-profile encounter order at an indirect transfer."""
    entries = []
    for target, (count, _) in outgoing.items():
        symbol = symbols.get(target, 0)
        entries.append(CallProfileEntry(symbol, 0 if symbol else target, count, 0))
    return tuple(entries)


@dataclass(frozen=True, slots=True)
class TargetPrefix:
    length: int
    misses: int

    def passes_miss_threshold(self, site_count: int, percentage: int) -> bool:
        return not percentage or bool(site_count and 100.0 * self.misses / site_count >= percentage)


@dataclass(frozen=True, slots=True)
class TargetWeights:
    raw_count: int
    raw_misses: int
    count: int
    misses: int


@dataclass(frozen=True, slots=True)
class ProfiledEdge:
    source: int
    target: int
    count: int
    misses: int


@dataclass(frozen=True, slots=True)
class CallPromotionLayout:
    inserted_blocks: tuple[int, ...]
    block_counts: tuple[int, ...]
    added_edges: tuple[ProfiledEdge, ...]
    continuation: int | None


@dataclass(frozen=True, slots=True)
class JumpTablePromotionLayout:
    source_count: int
    inserted_blocks: tuple[int, ...]
    block_counts: tuple[int, ...]
    guard_edges: tuple[ProfiledEdge, ...]
    fallback_edges: tuple[ProfiledEdge, ...]


@dataclass(frozen=True, slots=True)
class IndexGuard:
    destination: int
    index: int
    compare_opcode: str


@dataclass(frozen=True, slots=True)
class IndexPromotion:
    guards: tuple[IndexGuard, ...]
    fallback_instructions: tuple[int, ...]


def plan_index_promotion(
    register: int,
    targets: Sequence[tuple[int, int]],
    fetch_instructions: Sequence[int],
    source_jump: int,
) -> IndexPromotion | None:
    if not register or any(not -(1 << 31) <= index < 1 << 31 for _, index in targets):
        return None
    short_forms = {"CMP64ri32": "CMP64ri8"}
    guards = tuple(
        IndexGuard(destination, index, shorten_opcode("CMP64ri32", ((1, register), (2, index)), short_forms))
        for destination, index in targets
    )
    fallback = tuple(instruction for instruction in fetch_instructions if instruction != source_jump)
    return IndexPromotion(guards, (*fallback, source_jump))


def immediate_promotion_operands(
    targets: Sequence[tuple[int, int]],
    method_targets: Sequence[tuple[int, int]] = (),
) -> tuple[tuple[int, int], ...] | None:
    """Return the symbol and addend or the numeric immediate for each guard."""
    if method_targets:
        if len(method_targets) != len(targets):
            raise ValueError("Method targets must be paired with the promoted targets")
        return tuple(method_targets)

    operands = []
    for symbol, address in targets:
        if symbol:
            operands.append((symbol, 0))
        elif -(1 << 31) <= address < 1 << 31:
            operands.append((0, address))
        else:
            return None
    return tuple(operands)


def select_jump_table_register(
    index_register: int,
    used_registers: Collection[int],
    live_registers: Collection[int],
    register_order: Sequence[int],
    *,
    by_target: bool,
) -> tuple[int, bool]:
    """Return the register and mode annotations before the flags check."""
    blocked = set(used_registers).union(live_registers)
    if index_register and index_register not in blocked:
        return index_register, by_target
    register = next((candidate for candidate in register_order if candidate not in blocked), 0)
    return register, bool(register)


def jump_table_options_allow_promotion(
    *, by_target: bool, scratch_register: int, allow_by_target: bool = False, allow_by_memory: bool = False,
) -> bool:
    """Apply Intel's two option checks to the mode returned by target selection."""
    if not by_target:
        return True
    return allow_by_target and (bool(scratch_register) or allow_by_memory)


def call_promotion_candidates(
    entries: Sequence[CallProfileEntry], *, original_calls: bool = False,
) -> tuple[CallProfileEntry, ...]:
    """Build the ranked targets for an indirect call with a source symbol."""
    candidates = (
        replace(entry, address=0) if entry.symbol else entry
        for entry in entries if entry.symbol or (original_calls and entry.address)
    )
    return tuple(sorted(candidates, key=lambda entry: (-entry.count, -entry.misses, entry.address)))


def block_admits_promotion(count: int | None, minimum: int = 100) -> bool:
    known = 0 if count is None or count == UNKNOWN_COUNT else count
    return known >= minimum


def trial_target_count(available: int, general_limit: int = 3, override: int = 0) -> int:
    limit = override or general_limit
    return min(limit, available) if limit else available


def frequency_prefix(
    targets: Sequence[TargetProfile],
    site_count: int,
    trial: int,
    total_percent: int,
    remaining_percent: int,
    *,
    by_target: bool = True,
) -> TargetPrefix:
    """Select a prefix of the caller's target order using unsigned profile words.

    The index path here covers the loop that admits targets with a single
    jump-table index. The caller handles switching promotion modes.
    """
    if not site_count:
        return TargetPrefix(0, 0)
    minimum_total = (total_percent * site_count) & UNKNOWN_COUNT
    remaining = site_count
    length = misses = 0
    for profile in islice(targets, trial):
        scaled_count = (100 * profile.count) & UNKNOWN_COUNT
        minimum_remaining = (remaining_percent * remaining) & UNKNOWN_COUNT
        if scaled_count < minimum_total or scaled_count < minimum_remaining:
            break
        if not by_target and profile.indices != 1:
            break
        remaining = (remaining - profile.count) & UNKNOWN_COUNT
        misses = (misses + profile.misses) & UNKNOWN_COUNT
        length += 1
    return TargetPrefix(length, misses)


def mispredict_prefix(
    targets: Sequence[TargetProfile], site_count: int, trial: int, threshold: int,
) -> TargetPrefix:
    """Accumulate a prefix until its miss rate reaches the required percentage."""
    if not site_count:
        return TargetPrefix(0, 0)
    budget = float(threshold)
    length = misses = 0
    for profile in islice(targets, trial):
        if budget <= 0:
            break
        budget -= 100.0 * float(profile.misses) / float(site_count)
        misses = (misses + profile.misses) & UNKNOWN_COUNT
        length += 1
    rate = 100.0 * float(misses) / float(site_count)
    if rate > 0 and rate >= threshold:
        return TargetPrefix(length, misses)
    return TargetPrefix(0, 0)


def scale_target_profiles(
    block_count: int, targets: Sequence[TargetProfile], *, by_target: bool = True,
) -> tuple[TargetWeights, ...]:
    """Produce both branch profile vectors from the full candidate distribution."""
    site_count = (sum(profile.count for profile in targets) & UNKNOWN_COUNT) or 1
    known = 0 if block_count == UNKNOWN_COUNT else block_count
    weights = []
    for target in targets:
        entries = 1 if by_target else max(1, target.indices)
        denominator = (entries * site_count) & UNKNOWN_COUNT
        profile = TargetWeights(
            ((target.count + entries - 1) & UNKNOWN_COUNT) // entries,
            ((target.misses + entries - 1) & UNKNOWN_COUNT) // entries,
            ((known * target.count) & UNKNOWN_COUNT) // denominator,
            ((known * target.misses) & UNKNOWN_COUNT) // denominator,
        )
        weights.extend((profile,) * entries)
    return tuple(weights)


def fix_call_promotion_layout(
    source: int,
    block_count: int,
    targets: Sequence[TargetProfile],
    generated_blocks: Sequence[int],
    *,
    tail: bool = False,
) -> CallPromotionLayout:
    """Model the profile and layout changes after Intel's call builder runs.

    The builder supplies alternating direct-call and guard blocks, ending in
    the indirect fallback and, for an ordinary call, a continuation. Move the
    source's previous successors to the returned continuation if present.
    """
    generated = tuple(generated_blocks)
    body_length = len(generated) - int(not tail)
    if body_length < 2 or body_length % 2 or body_length // 2 > len(targets):
        raise ValueError("unexpected promoted call block sequence")
    pairs = generated[:body_length]
    continuation = None if tail else generated[-1]

    weights = scale_target_profiles(block_count, targets)
    remaining = 0 if block_count == UNKNOWN_COUNT else block_count
    counts = {}
    edges = []
    guard = source
    for index in range(0, len(pairs), 2):
        direct, next_block = pairs[index:index + 2]
        profile = weights[index // 2]
        if index:
            counts[guard] = remaining
        counts[direct] = profile.count
        remaining = (remaining - profile.count) & UNKNOWN_COUNT
        edges.append(ProfiledEdge(guard, next_block, remaining, 0))
        edges.append(ProfiledEdge(guard, direct, profile.count, profile.misses))
        if continuation is not None:
            edges.append(ProfiledEdge(direct, continuation, profile.count, 0))
        guard = next_block

    counts[guard] = remaining
    if continuation is not None:
        counts[continuation] = block_count
        edges.append(ProfiledEdge(guard, continuation, remaining, 0))
        inserted = (pairs[0], continuation, *pairs[1:])
    else:
        inserted = pairs
    return CallPromotionLayout(inserted, tuple(counts[i] for i in inserted), tuple(edges), continuation)


def fix_jump_table_promotion_layout(
    source: int,
    block_count: int,
    targets: Sequence[TargetProfile],
    target_blocks: Sequence[int],
    generated_blocks: Sequence[int],
    previous_edges: Sequence[ProfiledEdge],
    *,
    by_target: bool = True,
) -> JumpTablePromotionLayout:
    """Repair a jump-table guard chain with the builder's fallback at its end."""
    generated = tuple(generated_blocks)
    if not generated or len(targets) != len(target_blocks):
        raise ValueError("unexpected jump-table promotion input")

    weights = scale_target_profiles(block_count, targets, by_target=by_target)
    destinations = target_blocks if by_target else tuple(
        destination
        for profile, destination in zip(targets, target_blocks)
        for _ in range(max(1, profile.indices))
    )
    if len(generated) > len(destinations):
        raise ValueError("jump-table guard has no profiled target")

    fallback = generated[-1]
    fallback_edges = [replace(edge, source=fallback) for edge in previous_edges]
    fallback_slots = {}
    for index, edge in enumerate(fallback_edges):
        fallback_slots.setdefault(edge.target, index)

    source_count = 0 if block_count == UNKNOWN_COUNT else block_count
    remaining = source_count
    counts = []
    guard_edges = []
    guard = source
    for next_block, destination, weight in zip(generated, destinations, weights):
        guard_edges.append(ProfiledEdge(guard, destination, weight.count, weight.misses))
        remaining = (remaining - weight.count) & UNKNOWN_COUNT
        guard_edges.append(ProfiledEdge(guard, next_block, remaining, 0))
        counts.append(remaining)
        if destination not in fallback_slots:
            raise ValueError(f"missing fallback edge to jump-table target {destination}")
        slot = fallback_slots[destination]
        edge = fallback_edges[slot]
        fallback_edges[slot] = replace(
            edge, count=max(0, edge.count - weight.raw_count),
            misses=max(0, edge.misses - weight.raw_misses),
        )
        guard = next_block

    return JumpTablePromotionLayout(
        source_count, generated, tuple(counts), tuple(guard_edges), tuple(fallback_edges),
    )
