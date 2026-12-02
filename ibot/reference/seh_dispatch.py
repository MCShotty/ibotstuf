"""Interpret AMD64 C scope rows for a search or an unwind through a reordered function."""

from collections.abc import Mapping, Sequence
from typing import NamedTuple

from .seh_scopes import Scope


class ScopeDispatch(NamedTuple):
    disposition: str
    landing: int | None
    scope_index: int
    calls: tuple[tuple[str, int, int], ...]


def dispatch_scopes(
    rows: Sequence[Scope], pc: int, *, flags: int, target: int, start_index: int,
    filter_results: Mapping[int, int],
) -> ScopeDispatch:
    """Use image-relative PCs and signed filter results. Report calls in table order."""
    calls = []
    resume = start_index
    for index in range(start_index, len(rows)):
        row = rows[index]
        if not row.begin <= pc < row.end:
            continue
        if flags & 0x66:
            if flags & 0x20:
                same_scope = any(r.begin <= target < r.end and (r.action, r.landing) == (row.action, row.landing)
                                 for r in rows)
                if same_scope or (row.landing and target == row.landing):
                    break
            if not row.landing:
                resume = index + 1
                calls.append(('cleanup', index, row.action))
        elif row.landing:
            if row.action != 1:
                calls.append(('filter', index, row.action))
                decision = filter_results[row.action]
                if decision < 0:
                    return ScopeDispatch('continue_execution', None, resume, tuple(calls))
                if decision == 0:
                    continue
            return ScopeDispatch('unwind_to_landing', row.landing, resume, tuple(calls))
    return ScopeDispatch('continue_search', None, resume, tuple(calls))
