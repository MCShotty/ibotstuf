"""Bucket order of the resource reads supplied to Intel's dependency-cycle scorer."""

from collections.abc import Iterable


Resource = tuple[int, int]
MASK64 = (1 << 64) - 1
MULTIPLIER = 0x9DDFEA08EB382D69
SEED = 0xFF51AFD7ED558CCD


def dependency_resource_hash(kind: int, value: int) -> int:
    """Hash a register (kind 0) or stack offset (kind 1) using Intel's eight-byte path."""
    if kind not in (0, 1):
        raise ValueError(f"Unknown dependency resource kind {kind}")
    high = ((value & 0xFFFF) * 37) ^ SEED
    mixed = ((8 + 8 * 37 * kind) ^ high) * MULTIPLIER & MASK64
    mixed = (mixed ^ (mixed >> 47) ^ high) * MULTIPLIER & MASK64
    return (mixed ^ (mixed >> 47)) * MULTIPLIER & MASK64


def _bucket(buckets: list[Resource | None], key: Resource) -> int:
    mask = len(buckets) - 1
    slot = dependency_resource_hash(*key) & mask
    step = 1
    while buckets[slot] is not None and buckets[slot] != key:
        slot = (slot + step) & mask
        step += 1
    return slot


def dependency_resource_buckets(insertions: Iterable[Resource]) -> tuple[Resource | None, ...]:
    """Build the append-only table in read discovery order. The scorer visits occupied slots in ascending order."""
    buckets: list[Resource | None] = []
    count = 0
    for kind, value in insertions:
        if kind == 0:
            key = (kind, value & 0xFFFF)
        elif kind == 1:
            key = (kind, ((value + (1 << 31)) & 0xFFFFFFFF) - (1 << 31))
        else:
            raise ValueError(f"Unknown dependency resource kind {kind}")
        if not buckets:
            buckets = [None] * 64
        slot = _bucket(buckets, key)
        if buckets[slot] is not None:
            continue
        if 4 * (count + 1) >= 3 * len(buckets):
            old = buckets
            buckets = [None] * (2 * len(old))
            for previous in old:
                if previous is not None:
                    buckets[_bucket(buckets, previous)] = previous
            slot = _bucket(buckets, key)
        buckets[slot] = key
        count += 1
    return tuple(buckets)
