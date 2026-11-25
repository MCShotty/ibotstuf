"""Offline target selection for indirect promotion in Intel 1.0.10072.1125."""

from collections.abc import Sequence
from dataclasses import dataclass
from itertools import islice

from .control_flow import UNKNOWN_COUNT


@dataclass(frozen=True, slots=True)
class TargetProfile:
    count: int
    misses: int
    indices: int = 0


@dataclass(frozen=True, slots=True)
class TargetPrefix:
    length: int
    misses: int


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
