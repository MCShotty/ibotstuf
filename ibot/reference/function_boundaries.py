"""Reconcile an AMD64 decoded function with Intel's sorted PE exception extent index."""

from bisect import bisect_left
from operator import itemgetter


def reconcile_function_extent(start, size, extents, read_bytes, *, call_flag, exclusion=0,
                              preserve_size=False, speculative=False):
    """Return the decoded size and exclusion byte after the boundary pass."""
    index = bisect_left(extents, start, key=itemgetter(0))
    exact = index < len(extents) and extents[index][0] == start
    end = start + size
    if exclusion:
        return size, 0 if exact and end == extents[index][1] else exclusion
    if len(extents) < 2:
        return size, 0
    if not exact:
        overlaps_previous = index > 0 and extents[index - 1][1] > start
        overlaps_next = index < len(extents) and extents[index][0] < end
        return size, int(bool(call_flag or overlaps_previous or overlaps_next))

    extent_end = extents[index][1]
    if extent_end - end in (0, 1):
        return size, 0
    if not preserve_size:
        extent_size = extent_end - start
        width = min(extent_size, 6)
        tail = read_bytes(extent_end - width, width)
        if len(tail) != width or not width:
            raise ValueError("Incomplete terminal bytes for PE exception extent")
        if (tail[-1] == 0xc3 or width >= 2 and tail[-2] == 0xeb or
                width >= 5 and tail[-5] == 0xe9 or
                width == 6 and tail[0] == 0xe8 and tail[-1] in (0x90, 0xcc)):
            size = extent_size
    return size, int(bool(speculative))
