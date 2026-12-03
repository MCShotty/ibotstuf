"""Apply Intel's forward vectorizer to the loops left by its filters."""

from collections.abc import Callable, Iterable


def lower_surviving_loops(heads: Iterable[int], lower: Callable[[int], bool],
                          clear_plan: Callable[[], None]) -> bool:
    """Visit each survivor in order. After the first success Intel clears the plan on every visit."""
    changed = False
    for head in heads:
        if lower(head):
            changed = True
        if changed:
            clear_plan()
    return changed
