"""Admission rules for Intel's profile-guided conditional branch conversion."""

from dataclasses import dataclass
from typing import NamedTuple

from .control_flow import UNKNOWN_COUNT
from .x86_shortening import Instruction


@dataclass(frozen=True)
class MispredictOptions:
    min_execution_count: int = 1_000
    min_known_rate_percent: int = 5
    min_mispredict_count: int = 10_000
    max_region_instructions: int = 10
    max_region_blocks: int = 2
    max_stack_instructions: int = 5
    function_limit: int = 0
    region_start: int = 0
    dry_run: bool = False


DEFAULT_OPTIONS = MispredictOptions()
MASK32 = (1 << 32) - 1


class RegionDecision(NamedTuple):
    next_region: int
    mark_function: bool
    rewrite: bool


class RegionRewrite(NamedTuple):
    instructions: tuple[Instruction, ...]
    count: int
    misses: int


def function_is_eligible(translatable: bool, state: int, excluded: bool, converted_functions: int,
                         options: MispredictOptions = DEFAULT_OPTIONS) -> bool:
    return bool(translatable and state == 2 and not excluded
                and (options.function_limit == 0 or converted_functions < options.function_limit))


def branch_is_eligible(successors: int, conditional: bool, execution_count: int, first_edge_count: int,
                       second_edge_count: int, mispredicts: int,
                       options: MispredictOptions = DEFAULT_OPTIONS) -> bool:
    if successors != 2 or not conditional or execution_count < options.min_execution_count:
        return False
    if mispredicts == UNKNOWN_COUNT or mispredicts < options.min_mispredict_count:
        return False
    total = (first_edge_count + second_edge_count) & MASK32
    # With zero total the native division produces infinity or NaN.
    return total == 0 or float(mispredicts) / float(total) >= options.min_known_rate_percent / 100.0


def region_fits(instructions: int, blocks: int, options: MispredictOptions = DEFAULT_OPTIONS) -> bool:
    return instructions <= options.max_region_instructions and blocks <= options.max_region_blocks


def stack_fits(stack_instructions: int, options: MispredictOptions = DEFAULT_OPTIONS) -> bool:
    return stack_instructions <= options.max_stack_instructions


def region_decision(ready: bool, regions_seen: int,
                    options: MispredictOptions = DEFAULT_OPTIONS) -> RegionDecision:
    if not ready:
        return RegionDecision(regions_seen, False, False)
    selected = regions_seen >= options.region_start
    return RegionDecision((regions_seen + 1) & MASK32, selected, selected and not options.dry_run)


def rewrite_region_head(instructions: tuple[Instruction, ...], lowered: tuple[Instruction, ...],
                        terminal_branch: int | None, count: int) -> RegionRewrite:
    """Install an already lowered region and carry its head count onto the exit edge."""
    if terminal_branch is not None:
        instructions = instructions[:terminal_branch] + instructions[terminal_branch + 1:]
    return RegionRewrite(instructions + lowered, 0 if count == UNKNOWN_COUNT else count, 0)
