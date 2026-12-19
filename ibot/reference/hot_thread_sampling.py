"""Startup sampling and hot-thread admission for Intel iBOT 1.0.10072.1125."""

from collections.abc import Iterable
from typing import NamedTuple

from .msvc_sort import msvc_sort


DEFAULT_HOT_THREAD_THRESHOLD = 6
DEFAULT_THREAD_LIMIT = 4
DEFAULT_COLD_TIME_LIMIT = 5
DEFAULT_DETECT_INTERVAL_SECONDS = 5
GRAPHICS_MODULES = ('nvwgf2umx.dll', 'D3D12Core.dll', 'D3D11Core.dll')
CPU_IDLE_SHARE = 0.01
_GRAPHICS_MODULE_KEYS = frozenset(name.casefold() for name in GRAPHICS_MODULES)
_UINT64_MASK = (1 << 64) - 1
_LATEST_DEADLINE = (1 << 63) - 1


class CpuTimes(NamedTuple):
    kernel: int
    user: int

    @property
    def total(self):
        return (self.kernel + self.user) & _UINT64_MASK


class CpuTotals(NamedTuple):
    process: int
    system: int


class SamplingDecision(NamedTuple):
    action: str
    checked: int
    consecutive_cold: int
    baseline: CpuTotals


def sampling_decision(current: CpuTotals, baseline: CpuTotals, checked: int, consecutive_cold: int,
                      *, cold_limit: int = DEFAULT_COLD_TIME_LIMIT,
                      loaded_modules: Iterable[str] = ()) -> SamplingDecision:
    """Select the next action during the running sampler's CPU-use check."""
    if checked >= 2 * cold_limit:
        return SamplingDecision('sample', checked, consecutive_cold, baseline)
    if not baseline.process or not baseline.system:
        return SamplingDecision('sample', checked, consecutive_cold, current)

    process_delta = (current.process - baseline.process) & _UINT64_MASK
    system_delta = (current.system - baseline.system) & _UINT64_MASK
    active = bool(system_delta) and float(process_delta) / float(system_delta) > CPU_IDLE_SHARE
    if active or any(name.casefold() in _GRAPHICS_MODULE_KEYS for name in loaded_modules):
        return SamplingDecision('sample', checked + 1, 0, current)
    consecutive_cold += 1
    action = 'stop' if consecutive_cold >= cold_limit else 'wait'
    return SamplingDecision(action, checked + 1, consecutive_cold, baseline)


def next_sample_deadline(now_ns: int, interval_seconds: int = DEFAULT_DETECT_INTERVAL_SECONDS) -> int:
    """Add the positive detection interval to the current steady-clock time."""
    return min(now_ns + max(interval_seconds, 0) * 1_000_000_000, _LATEST_DEADLINE)


def ranked_thread_shares(samples: Iterable[tuple[int, CpuTimes | None]],
                         process_time: CpuTimes) -> tuple[tuple[int, float], ...]:
    """Rank available nonzero thread times by their cumulative share of process CPU time."""
    total = process_time.total
    if not total:
        return ()
    shares = [(thread, float(times.total) / float(total)) for thread, times in samples if times is not None and times.total]
    msvc_sort(shares, lambda left, right: left[1] > right[1])
    return tuple(shares)


def hot_thread_candidates(samples: Iterable[tuple[int, CpuTimes | None]], process_time: CpuTimes,
                          *, pin_hot_threads: bool = True, threshold_percent: int = DEFAULT_HOT_THREAD_THRESHOLD,
                          seat_limit: int = DEFAULT_THREAD_LIMIT) -> tuple[int, ...]:
    """Return admitted thread IDs in the native set order."""
    if not pin_hot_threads or not seat_limit:
        return ()
    if seat_limit < 0:
        raise ValueError('Expected a nonnegative thread limit')
    ranked = ranked_thread_shares(samples, process_time)
    threshold = threshold_percent * 0.01
    return tuple(sorted({thread for thread, share in ranked[:seat_limit] if share >= threshold}))
