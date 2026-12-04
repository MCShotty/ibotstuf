"""Function candidates and decode windows for an AMD64 code section."""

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


def _direct_call_starts(section_start, section_end, calls, profile_sources, strict):
    return {target for _, target in calls if section_start <= target <= section_end
            and (not strict or profile_sources is not None and target in profile_sources)}


def _shared_jump_rounds(initial, jumps):
    seeds = set(initial)
    if not seeds:
        return ()
    rounds = []
    sources = defaultdict(list)
    for source, target in jumps:
        sources[target].append(source)
    starts = sorted(seeds)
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
        starts = sorted(seeds)
    return tuple(rounds)


def direct_function_candidates(section_start, section_end, calls, jumps, *, profile_sources=None, strict=False):
    """Scan direct (source, target) pairs. An empty attached profile still enables the jump pass."""
    seeds = _direct_call_starts(section_start, section_end, calls, profile_sources, strict)
    rounds = _shared_jump_rounds(seeds, jumps) if profile_sources is not None else ()
    return CandidateStarts(tuple(sorted(seeds)), rounds)


def profiled_section_candidates(section_start, section_end, exception_starts, calls, jumps, indirect_calls,
                                indirect_jumps, outgoing, *, strict=False):
    """Combine exception entries, decoded transfers and sampled indirect destinations within one section."""
    seeds = _direct_call_starts(section_start, section_end, calls, outgoing, strict)
    seeds.update(pc for pc in exception_starts if section_start <= pc <= section_end)
    if outgoing is not None:
        seeds.update(target for pc in indirect_calls for target in outgoing.get(pc, ())
                     if section_start <= target <= section_end)
        edges = list(jumps)
        edges.extend((pc, target) for pc in indirect_jumps for target in outgoing.get(pc, ()))
        for added in _shared_jump_rounds(seeds, edges):
            seeds.update(added)
    return tuple(sorted(seeds))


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
