"""Model the x86-64 compiler's internal sections for a Windows PE."""

from bisect import bisect_right
from typing import NamedTuple


class CompilerSection(NamedTuple):
    name: str
    start: int
    size: int
    alignment: int
    flags: int

    @classmethod
    def code(cls, name, start, size):
        return cls(name, start, size, 16, 6)

    @classmethod
    def table(cls, start, size):
        return cls(f'HWPGO_JUMP_TABLE/{start}', start, size, 1, 3)

    @classmethod
    def decoded_table(cls, start, target_count, kind):
        width = 8 if kind == 1 else 4
        return cls.table(start, (target_count + 32) * width)


def section_at(by_address, address):
    """Look up an address in the stably start-sorted list of indexed sections."""
    i = bisect_right(by_address, address, key=lambda section: section.start) - 1
    if i < 0:
        return None
    section = by_address[i]
    if address < section.start + max(1, section.size):
        return section
    return None
