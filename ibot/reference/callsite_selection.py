"""Module-wide profile budget for indirect promotion in iBOT 1.0.10072.1125."""

from collections.abc import Collection, Mapping
from dataclasses import dataclass
import struct
from typing import NamedTuple

from .control_flow import UNKNOWN_COUNT
from .promotion import (
    CallProfileEntry, PromotionOptions, TargetProfile, block_admits_promotion, call_promotion_candidates,
    frequency_prefix, mispredict_prefix, trial_target_count,
)


class CallSite(NamedTuple):
    function: int
    instruction: int


class CallSiteProfile(NamedTuple):
    block_count: int | None
    entries: tuple[CallProfileEntry, ...]


@dataclass(frozen=True, slots=True)
class HotCallSites:
    ranked: tuple[tuple[CallSite, int], ...]
    budget: int | None
    marked: frozenset[CallSite]
    functions: frozenset[int]

    def admits(self, site: CallSite) -> bool:
        return site.function in self.functions and (self.budget is None or site in self.marked)


def _binary32(value: float) -> float:
    return struct.unpack("<f", struct.pack("<f", value))[0]


def _unsigned_to_binary32(value: int) -> float:
    # Round the integer directly. Converting via binary64 can double-round
    # a 64-bit profile count on either side of a binary32 midpoint.
    shift = max(0, value.bit_length() - 24)
    if shift == 0:
        return float(value)
    significand, low = divmod(value, 1 << shift)
    half = 1 << (shift - 1)
    if low > half or (low == half and significand & 1):
        significand += 1
    return float(significand << shift)


def select_hot_callsites(
    functions: Collection[int], weights: Mapping[CallSite, int], percentage: int = 99,
) -> HotCallSites:
    """Rank eligible call and jump-table sites together before applying block thresholds."""
    if not 0 <= percentage <= 0xFFFFFFFF:
        raise ValueError("icp-top-callsites must fit an unsigned 32-bit option")
    if not percentage:
        return HotCallSites((), None, frozenset(), frozenset(functions))
    owners = frozenset(functions)
    if any(site.function not in owners or not 0 <= weight <= UNKNOWN_COUNT for site, weight in weights.items()):
        raise ValueError("Each site needs a module owner and an unsigned 64-bit profile weight")
    ranked = tuple(sorted(weights.items(), key=lambda item: (item[1], item[0].instruction, item[0].function),
                          reverse=True))
    total = sum(weights.values()) & UNKNOWN_COUNT
    fraction = _binary32(_unsigned_to_binary32(percentage) / 100)
    product = _binary32(fraction * _unsigned_to_binary32(total))
    # CVTTSS2SI produces INT64_MIN for positive values outside the signed range.
    budget = int(product) if product < 1 << 63 else -(1 << 63)
    remaining = budget & UNKNOWN_COUNT
    previous = UNKNOWN_COUNT
    marked = set()
    for site, weight in ranked:
        if not 0 < remaining < 1 << 63 and weight != previous:
            break
        marked.add(site)
        remaining = (remaining - weight) & UNKNOWN_COUNT
        previous = weight
    return HotCallSites(ranked, budget, frozenset(marked), frozenset(site.function for site in marked))


def plan_profiled_calls(
    functions: Collection[int], profiles: Mapping[CallSite, CallSiteProfile], *,
    percentage: int | None = None, original_calls: bool = False, options: PromotionOptions = PromotionOptions(),
    jump_table_weights: Mapping[CallSite, int] | None = None,
) -> tuple[HotCallSites, dict[CallSite, tuple[CallProfileEntry, ...]]]:
    """Return the selected target prefix at each scanned, profiled ordinary call."""
    candidates = {site: call_promotion_candidates(profile.entries, original_calls=original_calls)
                  for site, profile in profiles.items()}
    weights = {site: sum(entry.count for entry in entries) & UNKNOWN_COUNT for site, entries in candidates.items()}
    if jump_table_weights:
        if weights.keys() & jump_table_weights.keys():
            raise ValueError("A call and a jump table cannot own the same instruction")
        weights.update(jump_table_weights)
    selection = select_hot_callsites(functions, weights, options.site_percentage if percentage is None else percentage)
    plans = {}
    for site, entries in candidates.items():
        admitted = 0
        if selection.admits(site) and block_admits_promotion(profiles[site].block_count, options.minimum_block_count):
            targets = tuple(TargetProfile(entry.count, entry.misses) for entry in entries)
            trial = trial_target_count(len(targets), options.general_limit, options.call_limit)
            if options.use_mispredicts:
                admitted = mispredict_prefix(targets, weights[site], trial, options.minimum_miss_percent).length
            else:
                prefix = frequency_prefix(targets, weights[site], trial, options.call_total_percent,
                                          options.call_remaining_percent)
                if prefix.passes_miss_threshold(weights[site], options.minimum_miss_percent):
                    admitted = prefix.length
        plans[site] = entries[:admitted]
    return selection, plans
