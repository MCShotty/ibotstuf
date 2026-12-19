"""Interpret the executable frequency setting used by decoded-function selection."""

from .profile_records import U64_MAX


DEFAULT_EXE_FREQUENCY = 20


def exe_frequency_threshold(frequency: int) -> int:
    """Sign-extend the configured DWORD for comparison with unsigned block counts."""
    dword = frequency & 0xffffffff
    return (dword - (1 << 32) if dword >= 1 << 31 else dword) & U64_MAX
