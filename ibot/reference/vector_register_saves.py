"""Refine vector register conflicts inside selected code regions and construct the integer save list."""

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass

from .vector_register_coloring import RegisterConstraints
from .vector_register_interference import LiveRanges, VIRTUAL_BASE


@dataclass(frozen=True)
class RegisterAccesses:
    definitions: tuple[int, ...]
    reads: tuple[int, ...]


@dataclass(frozen=True)
class DiscoveredRegisters:
    registers: frozenset[int]
    exempt_integers: frozenset[int]
    exempt_other: frozenset[int]


def discover_registers(rows: Iterable[RegisterAccesses], integer_class: Collection[int]) -> DiscoveredRegisters:
    """Discover registers in lifted block-map order, examining each row's outputs before its inputs."""
    seen: set[int] = set()
    exempt: set[int] = set()
    for row in rows:
        for register in row.definitions:
            if register and register not in seen:
                seen.add(register)
                if register < VIRTUAL_BASE:
                    exempt.add(register)
        seen.update(register for register in row.reads if register)
    return DiscoveredRegisters(frozenset(seen), frozenset(exempt.intersection(integer_class)),
                               frozenset(exempt.difference(integer_class)))


def ordinary_region_registers(instructions: Iterable[tuple[int, int, Sequence[int]]],
                              regions: Sequence[tuple[int, int]]) -> frozenset[int]:
    """Collect definitions and register-valued inputs of active ordinary instructions in selected regions."""
    touched = set()
    for position, definition, inputs in instructions:
        if any(start <= position < end for start, end in regions):
            if definition:
                touched.add(definition)
            touched.update(inputs)
    return frozenset(touched)


def covered_live_intervals(live: Sequence[tuple[int, int]], regions: Sequence[tuple[int, int]]) -> bool:
    """Check whether the selected regions cover every positive-length portion of the ranges."""
    ordered = sorted(regions)
    for start, end in live:
        position = start
        for lower, upper in ordered:
            if position >= end or lower > position:
                break
            position = max(position, upper)
        if position < end:
            return False
    return True


def refine_region_conflicts(live: LiveRanges, regions: Sequence[tuple[int, int]], region_registers: Collection[int],
                            initial: Mapping[int, RegisterConstraints], selectable: Collection[int]):
    graph = {}
    preserved = set()
    active, available = set(region_registers), set(selectable)
    for v, constraints in initial.items():
        second = constraints.second_exclusions
        if covered_live_intervals(live[v], regions):
            removed = (second - active) & available
            preserved.update(removed)
            second = second - removed
        graph[v] = RegisterConstraints(constraints.first_exclusions, second, constraints.neighbors)
    return graph, frozenset(preserved)


def integer_save_plan(region_preserves: Collection[int], assigned_roots: Iterable[int],
                      exempt_roots: Collection[int]) -> tuple[int, ...]:
    """Combine region-preserved roots with assigned integers requiring saves, in register ID order."""
    return register_save_plan(region_preserves, assigned_roots, exempt_roots, {})


def register_save_plan(region_preserves: Collection[int], assigned_roots: Iterable[int],
                       exempt_roots: Collection[int], stack_aliases: Mapping[int, int]) -> tuple[int, ...]:
    """Use the stack-width alias for each required root and emit saves in physical register order."""
    required = set(region_preserves) | set(assigned_roots).difference(exempt_roots)
    return tuple(sorted({stack_aliases.get(r, r) for r in required}))
