"""Intel's candidate-start pass on a decoded section with direct control transfers."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass


@dataclass(frozen=True)
class CandidateStarts:
    call_seeds: tuple[int, ...]
    promotions: tuple[tuple[int, ...], ...]

    @property
    def starts(self):
        starts = set(self.call_seeds)
        for group in self.promotions:
            starts.update(group)
        return tuple(sorted(starts))


def _owner(starts, address):
    # The native lower_bound rejects end(), even when the last start precedes the address.
    index = bisect_left(starts, address)
    if index == len(starts):
        return None
    if starts[index] == address:
        return address
    return starts[index - 1] if index else None


def direct_function_candidates(section_start, section_end, calls, jumps, *, profile_sources=None, strict=False):
    """Scan direct (source, target) pairs. An empty attached profile still enables the jump pass."""
    seeds = {target for _, target in calls if section_start <= target <= section_end
             and (not strict or profile_sources is not None and target in profile_sources)}
    call_seeds = tuple(sorted(seeds))
    rounds = []
    if call_seeds and profile_sources is not None:
        sources = defaultdict(list)
        for source, target in jumps:
            sources[target].append(source)
        starts = call_seeds
        while True:
            added = []
            for target, sites in sources.items():
                if target in seeds or len(sites) < 2:
                    continue
                owner = _owner(starts, target)
                if owner is None:
                    continue
                other_owners = {_owner(starts, site) for site in sites} - {None, owner}
                if len(other_owners) > 1:
                    added.append(target)
            if not added:
                break
            rounds.append(tuple(sorted(added)))
            seeds.update(added)
            starts = tuple(sorted(seeds))
    return CandidateStarts(call_seeds, tuple(rounds))


def profiled_candidate_windows(starts, section_end, exception_extents, incoming):
    """Return each candidate's decode limit and admission at the raw incoming-address gate."""
    starts = sorted(set(starts))
    extents = dict(exception_extents)
    addresses = None if incoming is None else sorted(incoming)
    windows = []
    for i, start in enumerate(starts):
        following = starts[i + 1] if i + 1 < len(starts) else section_end
        end = extents.get(start, following)
        admitted = True
        if addresses is not None:
            first = bisect_left(addresses, start)
            admitted = first < len(addresses) and addresses[first] <= end
        windows.append((start, end, admitted))
    return tuple(windows)


def decoder_window(start, limit, failure_positions):
    """Clip a candidate window at the first indexed failure and test the decoder's eight-byte minimum."""
    index = bisect_left(failure_positions, start)
    if index < len(failure_positions) and failure_positions[index] < limit:
        limit = failure_positions[index]
    return limit, limit - start >= 8
