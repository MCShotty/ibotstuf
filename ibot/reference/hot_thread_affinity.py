"""Affinity mask decisions in the Intel runtime hot-thread controller."""

from collections.abc import Iterable, Iterator, Mapping
from typing import NamedTuple

from .hot_thread_topology import automatic_processor_mask


class ConfiguredPins(NamedTuple):
    mask: int
    seat_limit: int
    automatic: bool
    enabled: bool


def configured_pins(request: int, dual_core: bool) -> ConfiguredPins:
    """Apply the configured affinity DWORD to the controller's fresh startup state."""
    mask = request & 0xFFFFFFFF
    if mask == 0:
        return ConfiguredPins(0, 4, True, True)
    if dual_core:
        mask &= 0x55555555
    if mask == 0:
        return ConfiguredPins(0, 4, False, False)
    seats = mask.bit_count()
    return ConfiguredPins(mask | (mask << 1) if dual_core else mask, seats, False, True)


def choose_identity_mask(thread_id: int, pinned_mask: int, identities: Mapping[int, int], dual_core: bool) -> int:
    """Return the deterministic identity binding for one selected thread."""
    if thread_id in identities:
        return identities[thread_id]
    step, mask = (2, 3) if dual_core else (1, 1)
    occupied = set(identities.values())
    fallback = 2
    for index in range(0, 64, step):
        candidate = mask << index
        if candidate & pinned_mask != candidate:
            continue
        if candidate not in occupied:
            return candidate
        fallback = candidate
    return fallback


def pin_is_active(thread_id: int, records: Iterable[tuple[int, int, int]]) -> bool:
    """Find a valid thread ID in records with both activity bytes set."""
    return thread_id != 0 and any(tid == thread_id and first and second for tid, first, second in records)


def legacy_affinity_request(request: int, process_mask: int, pinned_mask: int, performance_mask: int, *,
                            active: bool, exclusive: bool, thread_id: int,
                            identities: Mapping[int, int] | None = None) -> int | None:
    """Return the mask passed to the original legacy API, with None for an empty active pin."""
    if active:
        if pinned_mask and identities is not None:
            mask = identities.get(thread_id, performance_mask)
        else:
            mask = pinned_mask or performance_mask
        return (mask & process_mask) or None
    if exclusive and pinned_mask:
        return process_mask & ~pinned_mask
    return request


def group_affinity_request(request: int, process_mask: int, pinned_mask: int, performance_mask: int, *,
                           active: bool, exclusive: bool) -> int:
    """Return the group request's mask after applying the controller's restrictions."""
    if active:
        return request & process_mask & (pinned_mask or performance_mask)
    if exclusive and pinned_mask:
        return request & process_mask & ~pinned_mask
    return request


class AutomaticPlacement(NamedTuple):
    mask: int
    chooser_seats: int | None
    restored: tuple[int, ...]
    opened: tuple[int, ...]
    requests: tuple[tuple[int, int], ...]


def automatic_thread_placement(previous: tuple[int, ...], previous_mask: int, selected: tuple[int, ...],
                               ranked: Iterable[int], process_mask: int, performance_mask: int,
                               words: Iterator[int]) -> AutomaticPlacement:
    """Apply one sampling cycle with the default, nonexclusive automatic placement policy."""
    if not selected:
        restored = tuple(ranked)
        requests = tuple((tid, process_mask) for tid in restored) if process_mask else ()
        return AutomaticPlacement(0, None, restored, restored, requests)
    chooser_seats = len(selected) if len(selected) != len(previous) else None
    mask = previous_mask if chooser_seats is None else automatic_processor_mask(performance_mask, chooser_seats, words)
    active = legacy_affinity_request(0, process_mask, mask, performance_mask, active=True, exclusive=False, thread_id=0)
    restored = tuple(tid for tid in previous if tid not in selected)
    requests = tuple((tid, active) for tid in selected if active is not None)
    if process_mask:
        requests += tuple((tid, process_mask) for tid in restored)
    return AutomaticPlacement(mask, chooser_seats, restored, selected + restored, requests)
