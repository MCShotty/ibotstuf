"""Classification and bounded detail collection in the vectorizer's loop-access check."""

from collections.abc import Iterable
from typing import NamedTuple


class DependenceScan(NamedTuple):
    severity: int
    examined: int
    details: tuple[tuple[int, int, int], ...] | None

    @property
    def safe(self) -> bool:
        return self.severity == 0


# Indexed by the eight dependence kinds returned by the address comparison.
_SEVERITY = (0, 1, 2, 0, 2, 2, 0, 2)


def scan_dependences(comparisons: Iterable[tuple[int, int, int]], *, detail_limit: int = 100,
                     collect_details: bool = True) -> DependenceScan:
    if not 0 <= detail_limit <= 0xFFFFFFFF:
        raise ValueError("detail_limit must fit the native unsigned 32-bit option")

    severity = examined = 0
    details = [] if collect_details else None
    for source, destination, kind in comparisons:
        if not 0 <= kind < len(_SEVERITY):
            raise ValueError("unknown loop-memory dependence kind")
        examined += 1
        severity = max(severity, _SEVERITY[kind])
        if details is not None:
            if kind:
                details.append((source, destination, kind))
            if len(details) >= detail_limit:
                details = None
        if details is None and severity:
            break
    return DependenceScan(severity, examined, None if details is None else tuple(details))
