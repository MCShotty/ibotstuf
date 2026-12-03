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
