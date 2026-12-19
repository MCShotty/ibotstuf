"""Run the vectorizer's selected-loop filters in original driver order."""

from collections.abc import Mapping, Sequence
from typing import NamedTuple

from .vector_carried_values import CarriedValues, check_carried_values
from .vector_counter_uses import CounterUseResult, check_counter_uses
from .vector_induction import InductionFunction
from .vector_lift_operands import LiftedOperands
from .vector_lift_uses import RegisterUseGraph
from .vector_lift_values import CalleeValue
from .vector_loop_outputs import LoopOutputResult, check_loop_outputs


class FilterResult(NamedTuple):
    returns: tuple[tuple[str, int], ...]
    counters: CounterUseResult | None = None
    outputs: LoopOutputResult | None = None
    carried: CarriedValues | None = None

    @property
    def survives(self) -> bool:
        return self.carried is not None and self.carried.rejected is None


def filter_selected_loop(caller: int, members: Sequence[int], functions: Mapping[int, InductionFunction],
                         graph: RegisterUseGraph, *, invariant_bases: bool, opcode_ids: Mapping[str, int],
                         indices: Mapping[CalleeValue, CalleeValue], comparisons: Sequence[CalleeValue],
                         bodies: Mapping[int, Sequence[tuple[int, LiftedOperands]]],
                         calls: Mapping[tuple[int, int], int]) -> FilterResult:
    """Start with the memory-base verdict and stop at the first gate that removes this candidate."""
    returns = [("memory_bases", int(invariant_bases))]
    if not invariant_bases:
        return FilterResult(tuple(returns))
    counters = check_counter_uses(caller, members, functions, graph, opcode_ids, indices, comparisons)
    returns.append(("counter_uses", int(counters.admitted)))
    if not counters.admitted:
        return FilterResult(tuple(returns), counters)
    outputs = check_loop_outputs(graph, caller, members, bodies, calls, counters.updates)
    returns.append(("loop_outputs", int(outputs.admitted)))
    if not outputs.admitted:
        return FilterResult(tuple(returns), counters, outputs)
    carried = check_carried_values(caller, members, functions, graph, counters.counters)
    returns.append(("carried_phis", int(carried.rejected is not None)))
    return FilterResult(tuple(returns), counters, outputs, carried)
