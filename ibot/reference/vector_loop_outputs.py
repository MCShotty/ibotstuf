"""Visit definitions and resolved calls in Intel's forward vectorizer loop-output check."""

from collections.abc import Collection, Mapping, Sequence
from typing import NamedTuple

from .vector_call_outputs import scan_callee_outputs
from .vector_lift_operands import LiftedOperands
from .vector_lift_uses import RegisterUseGraph
from .vector_lift_values import CalleeValue, Value, function_value
from .vector_uses import terminal_consumers


class LoopOutputResult(NamedTuple):
    admitted: bool
    checks: tuple[tuple[str, CalleeValue], ...]
    counts: tuple[int, ...]
    rejected_at: tuple[int, int] | None


def check_loop_outputs(graph: RegisterUseGraph, caller: int, loop_blocks: Sequence[int],
                       bodies: Mapping[int, Sequence[tuple[int, LiftedOperands]]],
                       calls: Mapping[tuple[int, int], int], updates: Collection[CalleeValue]) -> LoopOutputResult:
    """Check a selected loop using its member order, resolved call sites and recognized induction updates."""
    members = set(loop_blocks)
    callees = {target for (b, _), target in calls.items() if b in members}
    uses = graph.call_consumers(callees)
    checks, counts = [], []
    for b in loop_blocks:
        for i, operands in bodies[b]:
            site = b, i
            if site in calls:
                scan = scan_callee_outputs(graph.definitions[calls[site]], uses, caller=caller, loop_blocks=members)
                checks.extend(("call_result", root) for root in scan.checked)
                if scan.count is not None:
                    counts.append(scan.count)
                if not scan.admitted:
                    return LoopOutputResult(False, tuple(checks), tuple(counts), site)
            elif operands.primary:
                root = function_value(caller, Value("instruction", b, i))
                if root in updates:
                    continue
                checks.append(("loop_value", root))
                if any(user.function != caller or user.source.block not in members
                       for user in terminal_consumers(root, graph.values)):
                    return LoopOutputResult(False, tuple(checks), tuple(counts), site)
    return LoopOutputResult(True, tuple(checks), tuple(counts), None)
