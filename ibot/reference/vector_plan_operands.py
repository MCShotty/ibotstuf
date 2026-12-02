"""Select the input for a packed operand of an Intel vector plan."""

from collections.abc import Mapping
from typing import NamedTuple


class OperandSelection(NamedTuple):
    operation: str
    part: int
    value: int
    anchor_lane: int | None = None


def select_vector_operand(part: int, packed: Mapping[int, int], scalar_lanes: Mapping[tuple[int, int], int],
                          *, width: int, scalable: bool, uniform: bool, underlying: int | None) -> OperandSelection:
    """Select a cached value or the materialization step for one unrolled part of a VPValue."""
    if part < 0 or width < 1:
        raise ValueError("A vector plan needs a positive width and a nonnegative part")
    single = width == 1 and not scalable
    for candidate in (part, 0) if part else (0,):
        if value := packed.get(candidate):
            return OperandSelection("reuse_packed", candidate, value)
        if first := scalar_lanes.get((candidate, 0)):
            if single:
                return OperandSelection("cache_scalar", candidate, first)
            if uniform or not scalar_lanes.get((candidate, width - 1)):
                return OperandSelection("broadcast_scalar", candidate, first, 0)
            return OperandSelection("assemble_lanes", candidate, first, width - 1)
    if not underlying:
        raise ValueError("The vector plan has no cached value or underlying scalar")
    return OperandSelection("cache_underlying" if single else "broadcast_underlying", 0, underlying)
