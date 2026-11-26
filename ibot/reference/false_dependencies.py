"""Admission rules for Intel's false-dependency breaker."""

from collections.abc import Iterable
from dataclasses import dataclass

from .x86_shortening import ANNOTATION_MARKER, IMMEDIATE, Instruction


SYMBOL = 5


@dataclass(frozen=True)
class FalseDependencyOptions:
    min_execution_count: int = 10_000
    min_chain_reduction: int = 15
    max_iterations: int = 65_536
    no_register_recovery: bool = False


DEFAULT_OPTIONS = FalseDependencyOptions()


def false_dependency_profile_eligible(count: int, child_entry_counts: Iterable[int],
                                      options: FalseDependencyOptions = DEFAULT_OPTIONS) -> bool:
    return count >= options.min_execution_count and all(value == 0 for value in child_entry_counts)


def false_dependency_call_form(row: Instruction, block_count: int) -> tuple[bool, bool]:
    """Return whether the form is eligible and whether it needs symbol resolution."""
    if not block_count:
        return True, False
    count = len(row.operands)
    for index in range(count - 1, -1, -1):
        kind, _ = row.operands[index]
        if kind == ANNOTATION_MARKER:
            count = index
            break
        if kind != IMMEDIATE:
            break
    direct = count == 1 and row.operands[0][0] == SYMBOL
    return direct, direct
