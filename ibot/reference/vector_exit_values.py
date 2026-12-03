"""Form the forward vectorizer's register summary at function return."""

from collections.abc import Collection, Mapping, Sequence
from typing import Generic, NamedTuple, TypeVar

T = TypeVar("T")


class ExitPhi(NamedTuple, Generic[T]):
    register: int
    incoming: tuple[tuple[int, T], ...]


def function_exit_values(visit_order: Sequence[int], successors: Mapping[int, Collection[int]],
                         end_values: Mapping[int, Sequence[T]]) -> tuple[T | ExitPhi[T], ...]:
    """Use the same lifted definition at every exit directly, or merge in visitation order."""
    exits = [block for block in visit_order if not successors[block]] or list(visit_order[-1:])
    result = []
    for register, values in enumerate(zip(*(end_values[block] for block in exits), strict=True)):
        first = values[0]
        if all(value == first for value in values):
            result.append(first)
        else:
            result.append(ExitPhi(register, tuple(zip(exits, values, strict=True))))
    return tuple(result)


def exported_registers(outputs: Sequence[T | ExitPhi[T]], entry: Sequence[T], candidates: Collection[int]) -> tuple[int, ...]:
    """Select ABI return registers whose exit value differs from their entry value."""
    if not outputs:
        return ()
    return tuple(r for r in sorted(candidates) if outputs[r] != entry[r])
