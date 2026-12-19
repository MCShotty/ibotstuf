"""Automatic per-thread affinity in Intel's identity-map policy."""

from collections.abc import Iterable, Iterator
from typing import NamedTuple

from .hot_thread_affinity import legacy_affinity_request
from .hot_thread_topology import automatic_processor_mask


IDENTITY_ATTEMPTS = 64


class IdentityPlacementState(NamedTuple):
    mask: int = 0
    bindings: tuple[tuple[int, int], ...] = ()


class IdentityPlacement(NamedTuple):
    state: IdentityPlacementState
    chooser_attempts: tuple[tuple[int, int], ...]
    fallback_threads: tuple[int, ...]
    opened: tuple[int, ...]
    requests: tuple[tuple[int, int], ...]


def _choose_identity(occupied: int, process_mask: int, performance_mask: int,
                     words: Iterator[int]) -> tuple[int, int, bool]:
    for attempt in range(1, IDENTITY_ATTEMPTS + 1):
        mask = automatic_processor_mask(performance_mask, 1, words)
        if mask and not mask & occupied:
            return mask, attempt, False

    eligible = process_mask & performance_mask
    fallback = 2
    for bit in range(2, 64):
        mask = 1 << bit
        if mask & eligible:
            fallback = mask
            if not mask & occupied:
                break
    return fallback, IDENTITY_ATTEMPTS, True


def automatic_identity_placement(previous: IdentityPlacementState, selected: Iterable[int], ranked: Iterable[int],
                                 process_mask: int, performance_mask: int, words: Iterator[int], *,
                                 exclusive: bool) -> IdentityPlacement:
    """Apply one sampling cycle, assuming each requested thread handle opens successfully."""
    current = tuple(sorted(set(selected)))
    if not current:
        opened = tuple(ranked)
        return IdentityPlacement(IdentityPlacementState(), (), (), opened,
                                 tuple((tid, process_mask) for tid in opened if process_mask))

    mask = previous.mask
    current_set = set(current)
    bindings = {}
    retired = []
    for tid, old_mask in previous.bindings:
        if tid in current_set:
            bindings[tid] = old_mask
        else:
            # A fallback binding can share a bit. Intel clears the departing mask directly.
            mask &= ~old_mask
            retired.append(tid)

    attempts, fallback_threads = [], []
    for tid in current:
        if tid not in bindings:
            placement, count, used_fallback = _choose_identity(mask, process_mask, performance_mask, words)
            bindings[tid] = placement
            mask |= placement
            attempts.append((tid, count))
            if used_fallback:
                fallback_threads.append(tid)

    active = ((tid, legacy_affinity_request(0, process_mask, mask, performance_mask, active=True,
                                           exclusive=exclusive, thread_id=tid, identities=bindings)) for tid in current)
    if exclusive:
        inactive = tuple(tid for tid in ranked if tid not in current_set)
        inactive_mask = process_mask & ~mask
    else:
        inactive = tuple(sorted(retired))
        inactive_mask = process_mask

    requests = tuple((tid, request) for tid, request in active if request is not None)
    requests += tuple((tid, inactive_mask) for tid in inactive if inactive_mask)
    state = IdentityPlacementState(mask, tuple((tid, bindings[tid]) for tid in current))
    return IdentityPlacement(state, tuple(attempts), tuple(fallback_threads), current + inactive, requests)
