"""Select and place Intel's scalar merge edit in an admitted, analyzed loop region."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import NamedTuple

from .dependency_resource_order import Resource, dependency_resource_buckets
from .false_dependencies import (
    DEFAULT_OPTIONS, DependencyState, DependencyUse, FalseDependencyOptions, can_delay_scalar_restore,
    false_dependency_score_eligible, replace_scalar_merge_source, restore_vector_lanes, scalar_merge_source,
    score_false_dependency_region,
)
from .x86_shortening import Instruction


Position = tuple[int, int]


@dataclass(frozen=True)
class ScalarDependencyRegion:
    entry_instruction: int
    anchor: int
    blocks: Mapping[int, Sequence[int]]
    rows: Mapping[int, Instruction]
    uses: Mapping[int, DependencyUse]
    incoming: Mapping[int, DependencyState]
    hot_positions: Sequence[Position]
    crossing_reads: Sequence[Resource]


class CycleScore(NamedTuple):
    complete: bool
    iterations: int
    path: tuple[Position, ...]


class ScalarEdit(NamedTuple):
    position: Position
    replacement: Instruction
    restore_index: int
    restore: Instruction | None


class ScalarDecision(NamedTuple):
    baseline: CycleScore
    trials: tuple[tuple[Position, CycleScore], ...]
    edit: ScalarEdit | None


def choose_scalar_rewrite(region: ScalarDependencyRegion, *, superregisters: Sequence[int],
                          legacy_xmm: frozenset[int], xmm15: int,
                          options: FalseDependencyOptions = DEFAULT_OPTIONS) -> ScalarDecision:
    """Return the first recoverable candidate on the original winning cycle. Indices refer to the input block."""
    resources = tuple(key for key in dependency_resource_buckets(region.crossing_reads) if key is not None)

    def score(cuts):
        return CycleScore(*score_false_dependency_region(
            region.entry_instruction, resources, region.hot_positions, region.uses, region.incoming, cuts,
            anchor=region.anchor, max_iterations=options.max_iterations,
        ))

    baseline = score(set())
    trials = []
    if baseline.complete:
        for position in baseline.path:
            block, pc = position
            row = region.rows[pc]
            lanes = scalar_merge_source(row.opcode)
            if lanes is None:
                continue
            source = row.operands[lanes.operand][1]
            register = superregisters[source]
            writer = region.incoming[pc].registers.get(register)
            if writer is None or writer.position[1] in (0, region.anchor) or writer.position not in baseline.path:
                continue
            trial = score({(position, (0, register))})
            trials.append((position, trial))
            # The trial call copies its best path even when it exhausts its search budget.
            if not false_dependency_score_eligible(len(baseline.path), len(trial.path), options):
                continue
            destination = row.operands[0][1]
            restore = None
            if not options.no_register_recovery:
                restore = restore_vector_lanes(source, destination, lanes.begin, lanes.end, legacy_xmm)
                if restore is None:
                    continue
            replacement = replace_scalar_merge_source(row, lanes, xmm15)
            if replacement is None:
                continue
            instructions = region.blocks[block]
            insert_at = instructions.index(pc) + 1
            while insert_at < len(instructions) and can_delay_scalar_restore(
                region.rows[instructions[insert_at]], lanes, source, destination, superregisters,
            ):
                insert_at += 1
            edit = ScalarEdit(position, replacement, insert_at, restore)
            return ScalarDecision(baseline, tuple(trials), edit)
    return ScalarDecision(baseline, tuple(trials), None)
