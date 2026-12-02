"""Form the forward vectorizer's register summary at function return."""

from collections.abc import Collection, Mapping, Sequence
from typing import NamedTuple


class ExitPhi(NamedTuple):
    register: int
    incoming: tuple[tuple[int, int], ...]


def function_exit_values(visit_order: Sequence[int], successors: Mapping[int, Collection[int]],
                         end_values: Mapping[int, Sequence[int]]) -> tuple[int | ExitPhi, ...]:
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
