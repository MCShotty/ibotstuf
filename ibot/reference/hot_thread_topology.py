"""Build the processor records and efficiency-class masks used by Intel's thread sampler."""

from collections.abc import Iterable, Iterator
from random import Random
from typing import NamedTuple


class CpuSet(NamedTuple):
    logical_processor: int
    core: int
    efficiency_class: int
    group: int


class ProcessorCore(NamedTuple):
    efficiency_class: int
    group: int
    mask: int


class ProcessorTopology(NamedTuple):
    records: tuple[CpuSet, ...]
    nonzero_class_mask: int
    zero_class_mask: int


def processor_topology(cpu_sets: Iterable[CpuSet], cores: Iterable[ProcessorCore]) -> ProcessorTopology:
    """Use returned CPU sets first, then the first group mask of each processor-core record."""
    records = list(cpu_sets)
    by_class = [0, 0]
    if records:
        for row in records:
            by_class[bool(row.efficiency_class)] |= 1 << (row.logical_processor & 63)
    else:
        for core in cores:
            for bit in range(64):
                if core.mask & (1 << bit):
                    index = len(records)
                    records.append(CpuSet(index, index, core.efficiency_class, core.group))
                    by_class[bool(core.efficiency_class)] |= 1 << bit
    return ProcessorTopology(tuple(records), by_class[1], by_class[0])


def placement_words(seed: int) -> Iterator[int]:
    """Produce the 32-bit MT19937 stream after Intel seeds it from one entropy word."""
    mask = (1 << 32) - 1
    state = [seed & mask]
    for index in range(1, 624):
        last = state[-1]
        state.append((1812433253 * (last ^ (last >> 30)) + index) & mask)
    generator = Random(0)
    generator.setstate((3, (*state, 624), None))
    while True:
        yield generator.getrandbits(32)


def automatic_processor_mask(nonzero_class_mask: int, seats: int, words: Iterator[int]) -> int:
    """Choose eligible processor bits using the runtime's forward shuffle."""
    nonzero_class_mask &= (1 << 64) - 1
    seats &= 0xffffffff
    candidates = [bit for bit in range(2, 64) if nonzero_class_mask & (1 << bit)]
    if len(candidates) < seats:
        return nonzero_class_mask
    for index in range(1, len(candidates)):
        bound = index + 1
        limit = ((1 << 32) // bound) * bound
        value = next(words)
        while value >= limit:
            value = next(words)
        other = value % bound
        candidates[index], candidates[other] = candidates[other], candidates[index]
    return sum(1 << bit for bit in candidates[:seats])
