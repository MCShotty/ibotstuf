"""Select trace IDs from populated Intel trace-agent catalog rows."""

from collections import defaultdict
from collections.abc import Iterable
from typing import NamedTuple


class CatalogRow(NamedTuple):
    trace_id: str
    image_identity: str
    rank: int


def preferred_trace_ids(rows: Iterable[CatalogRow], loaded_identities: Iterable[str]) -> frozenset[str]:
    """Return all possible winners. Intel's SQL leaves equal scores unordered."""
    loaded = set(loaded_identities)
    groups = defaultdict(list)
    for row in rows:
        groups[row.trace_id].append(row)

    scores = {trace_id: (len(group), max(row.rank for row in group))
              for trace_id, group in groups.items() if all(row.image_identity in loaded for row in group)}
    best = max(scores.values(), default=None)
    return frozenset(trace_id for trace_id, score in scores.items() if score == best)
