"""Check the remaining register merges before Intel's forward vectorizer enters lowering."""

from collections.abc import Collection, Mapping, Sequence
from typing import NamedTuple

from .vector_induction import InductionFunction, definition_leaves
from .vector_lift_uses import RegisterUseGraph
from .vector_lift_values import CalleeValue, Value, defining_block, function_value
from .vector_uses import terminal_consumers


class CarriedValues(NamedTuple):
    rejected: CalleeValue | None
    queries: tuple[tuple[str, CalleeValue], ...]


def defined_in_loop(key: CalleeValue, caller: int, members: Collection[int]) -> bool:
    return key.function == caller and defining_block(key) in members


def check_carried_values(caller: int, members: Sequence[int], functions: Mapping[int, InductionFunction],
                         graph: RegisterUseGraph, counters: Collection[CalleeValue]) -> CarriedValues:
    queries = []
    for b in members:
        merges = functions[caller].blocks[b].merges
        for r in reversed(merges):
            root = function_value(caller, Value("merge", b, r))
            incoming = merges[r]
            if root in counters or (incoming and all(value == incoming[0] for value in incoming)):
                continue
            queries.append(("definitions", root))
            if any(defined_in_loop(v, caller, members) for v in definition_leaves(root, functions)):
                queries.append(("uses", root))
                if any(defined_in_loop(v, caller, members) for v in terminal_consumers(root, graph.values)):
                    return CarriedValues(root, tuple(queries))
    return CarriedValues(None, tuple(queries))
