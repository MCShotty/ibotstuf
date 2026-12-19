"""Repair an ordinary x86 conditional branch after its blocks have been placed."""

from collections.abc import Mapping
from dataclasses import dataclass, replace

from .control_flow import Edge, EdgeKind


@dataclass(frozen=True, slots=True)
class ConditionalBranch:
    condition: int
    taken: Edge
    fallthrough: Edge
    jump_target: int | None


def repair_conditional(condition: int, taken: Edge, fallthrough: Edge, *,
                       source: int, next_block: int | None,
                       fragments: Mapping[int, int]) -> ConditionalBranch:
    """Choose the Jcc predicate, logical edge order and optional trailing JMP.

    The two distinct successors are supplied in CFG order. The next block
    is the next in physical order and may start another fragment. Profile
    words belong to destinations even when their branch roles change.
    """
    if not 0 <= condition < 16:
        raise ValueError("expected an ordinary x86 condition code")
    if (taken.kind, fallthrough.kind) != (EdgeKind.TAKEN, EdgeKind.FALLTHROUGH):
        raise ValueError("expected taken and fallthrough edges in CFG order")
    if taken.target == fallthrough.target:
        raise ValueError("the conditional branch must have distinct successors")

    fragment = fragments[source]
    if next_block is not None and fragments[next_block] != fragment:
        next_block = None
    if next_block == taken.target or (
        next_block != fallthrough.target
        and fragments[taken.target] != fragment
        and fragments[fallthrough.target] == fragment
    ):
        condition ^= 1
        taken, fallthrough = replace(fallthrough, kind=EdgeKind.TAKEN), replace(taken, kind=EdgeKind.FALLTHROUGH)
    jump_target = None if next_block == fallthrough.target else fallthrough.target
    return ConditionalBranch(condition, taken, fallthrough, jump_target)
