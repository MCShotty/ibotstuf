"""Derive terminal register users and call-output decisions from the settled physical-register graphs."""

from collections import defaultdict
from collections.abc import Collection, Mapping, Sequence
from typing import NamedTuple

from .vector_call_outputs import CallOutputDecision, Consumer, check_call_outputs
from .vector_exit_values import ExitPhi
from .vector_lift_values import BlockValues, CalleeValue, Producer, Value, function_value
from .vector_uses import ValueUses, terminal_consumers


FunctionState = tuple[Mapping[int, BlockValues], Sequence[Producer | ExitPhi[Producer]]]


class RegisterUseGraph(NamedTuple):
    values: dict[CalleeValue, ValueUses[CalleeValue]]
    definitions: dict[int, dict[int, CalleeValue]]

    def call_consumers(self, calls: Collection[int]):
        roots = {v for callee in calls for v in self.definitions[callee].values()}
        return {v: {Consumer(user.function, user.source.block) for user in terminal_consumers(v, self.values)}
                for v in roots}

    def call_outputs(self, calls: Sequence[int], *, caller: int, loop_blocks: Collection[int]) -> CallOutputDecision:
        return check_call_outputs(calls, self.definitions, self.call_consumers(calls), caller=caller, loop_blocks=loop_blocks)


def register_use_graph(functions: Mapping[int, FunctionState]) -> RegisterUseGraph:
    """Reverse ordinary register reads and forward uses through block and function-exit merges.

    Call snapshots have no attached terminal consumer. Imported producers already carry the
    defining function's identity, including when another caller passes them on.
    """
    users, forwarding, definitions = defaultdict(list), set(), {}
    for function, (blocks, outputs) in functions.items():
        for b, state in blocks.items():
            for ordinal, sources in state.reads.items():
                user = function_value(function, Value("instruction", b, ordinal))
                users.setdefault(user, [])
                for source in sources:
                    users[function_value(function, source)].append(user)
            for r, sources in state.merges.items():
                merge = function_value(function, Value("merge", b, r))
                forwarding.add(merge)
                users.setdefault(merge, [])
                for source in sources:
                    users[function_value(function, source)].append(merge)
        definitions[function] = {}
        for r, output in enumerate(outputs):
            key = function_value(function, output)
            users.setdefault(key, [])
            if isinstance(output, ExitPhi):
                forwarding.add(key)
                for _, source in output.incoming:
                    users[function_value(function, source)].append(key)
            if not (isinstance(output, Value) and output.kind == "entry"):
                definitions[function][r] = key
    values = {key: ValueUses(tuple(reads), forwarding=key in forwarding,
                             attached=isinstance(key.source, Value) and key.source.kind in ("instruction", "merge"))
              for key, reads in users.items()}
    return RegisterUseGraph(values, definitions)
