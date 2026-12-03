"""Check how all recognized counters are consumed and which updates the loop exits compare."""

from collections.abc import Collection, Mapping, Sequence
from typing import NamedTuple

from .vector_induction import InductionFunction, recognize_induction
from .vector_lift_uses import RegisterUseGraph
from .vector_lift_values import CalleeValue, Value, function_value
from .vector_masks import integer_compare_opcode
from .vector_uses import terminal_consumers


class CounterUseResult(NamedTuple):
    admitted: bool
    reason: str
    counters: frozenset[CalleeValue]
    updates: frozenset[CalleeValue]


def exit_comparisons(caller: int, members: Sequence[int], successors: Sequence[Sequence[int]],
                     function: InductionFunction, branches: Collection[tuple[int, int]],
                     opcode_ids: Mapping[str, int]) -> tuple[CalleeValue, ...]:
    comparisons = []
    for b in members:
        exits = sum(dst not in members for dst in successors[b])
        if not exits:
            continue
        seen_branch = False
        for i in reversed(range(len(function.rows[b]))):
            if (b, i) in branches:
                seen_branch = True
            elif seen_branch and integer_compare_opcode(opcode_ids[function.rows[b][i].opcode]):
                comparisons.extend([function_value(caller, Value("instruction", b, i))] * exits)
                break
    return tuple(comparisons)


def check_counter_uses(caller: int, members: Sequence[int], functions: Mapping[int, InductionFunction],
                       graph: RegisterUseGraph, opcode_ids: Mapping[str, int], indices: Mapping[CalleeValue, CalleeValue],
                       comparisons: Sequence[CalleeValue]) -> CounterUseResult:
    """Publish the full sets of counters and updates only after their consumers and exit comparisons pass."""
    counters, updates = set(), set()
    if members:
        head = members[0]
        for r in functions[caller].blocks[head].merges:
            root = function_value(caller, Value("merge", head, r))
            recurrence = recognize_induction(root, caller, members, functions, opcode_ids)
            if recurrence is not None:
                counters.add(root)
                updates.add(recurrence.update)
    if not counters:
        return CounterUseResult(False, "no_counter", frozenset(), frozenset())
    for root in counters:
        for user in terminal_consumers(root, graph.values) - updates:
            source = user.source
            reads = functions[user.function].blocks[source.block].reads[source.index]
            occurrences = sum(function_value(user.function, v) == root for v in reads)
            if indices.get(user) != root or occurrences != 1:
                return CounterUseResult(False, "counter_read", frozenset(), frozenset())
    for compare in comparisons:
        source = compare.source
        reads = functions[compare.function].blocks[source.block].reads[source.index]
        if not any(function_value(compare.function, v) in updates for v in reads):
            return CounterUseResult(False, "exit_compare", frozenset(), frozenset())
    return CounterUseResult(True, "accepted", frozenset(counters), frozenset(updates))
