"""Physical register selection for Intel's vectorized code."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class RegisterConstraints:
    first_exclusions: frozenset[int]
    second_exclusions: frozenset[int]
    neighbors: frozenset[int]


@dataclass(frozen=True)
class RegisterChoice:
    physical: int
    search_pass: int


def choose_vector_register(candidates: Sequence[int], constraints: RegisterConstraints,
                           assignments: Mapping[int, int]) -> RegisterChoice | None:
    """Choose a physical root for one virtual from its ordered, canonical register class.

    Both searches respect assignments of interfering neighbors. Each search uses
    its own set of excluded physical roots. Exhaustion sends the caller to spills.
    """
    occupied = {assignments[v] for v in constraints.neighbors if v in assignments}
    for search_pass, excluded in enumerate((constraints.first_exclusions, constraints.second_exclusions), 1):
        for physical in candidates:
            if physical not in excluded and physical not in occupied:
                return RegisterChoice(physical, search_pass)
    return None


@dataclass(frozen=True)
class SpillDecision:
    first_unused_neighbor_slot: int
    stored_group: int


@dataclass
class RegisterGroupAllocation:
    choices: dict[int, RegisterChoice]
    spills: dict[int, SpillDecision]
    spill_group_count: int


def allocate_register_groups(groups: Sequence[Sequence[int]], candidates: Sequence[Sequence[int]],
                             constraints: Mapping[int, RegisterConstraints]) -> RegisterGroupAllocation:
    """Assign ordered groups to x86 registers and reproduce the spill records when both searches exhaust.

    The low bits of the first virtual choose the register class for the group. Intel compares
    successive slot numbers against neighboring spill records, then stores the outer group index.
    """
    assigned, choices, spills = {}, {}, {}
    extent = 0
    for group_index, group in enumerate(groups):
        if not group:
            continue
        ordered = candidates[int(bool(group[0] & 3))]
        for virtual in group:
            conflict = constraints[virtual]
            choice = choose_vector_register(ordered, conflict, assigned)
            if choice is not None:
                assigned[virtual] = choice.physical
                choices[virtual] = choice
                continue
            occupied = {spills[n].stored_group for n in conflict.neighbors if n in spills}
            first_free = 0
            while first_free in occupied:
                first_free += 1
            spills[virtual] = SpillDecision(first_free, group_index)
            extent = max(extent, group_index + 1)
    return RegisterGroupAllocation(choices, spills, extent)
