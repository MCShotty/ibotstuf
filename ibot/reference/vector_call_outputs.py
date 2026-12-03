"""The call-result part of Intel's forward vectorizer loop-output check."""

from collections.abc import Collection, Hashable, Mapping, Sequence
from typing import NamedTuple, TypeVar


# Register IDs in Intel's x64 return mask: RAX, RCX, RDX, ZMM0 and ZMM1.
RETURN_REGISTERS = frozenset((51, 54, 56, 247, 248))
T = TypeVar("T", bound=Hashable)


class Consumer(NamedTuple):
    function: int
    block: int


class CallOutputDecision(NamedTuple):
    admitted: bool
    counts: tuple[int, ...]


def check_call_outputs(
    calls: Sequence[int],
    definitions: Mapping[int, Mapping[int, T]],
    uses: Mapping[T, Collection[Consumer]],
    *,
    caller: int,
    loop_blocks: Collection[int],
) -> CallOutputDecision:
    """Check resolved callees in visitation order against their shared lifted definitions.

    Each callee maps canonical registers to its noninitial exit values. The
    use lists contain attached terminal consumers after following forwarding
    values. Counts include only calls that reached Intel's numerical check.
    """
    counts = []
    for callee in calls:
        used = 0
        for register, value in definitions[callee].items():
            consumers = uses.get(value, ())
            if not consumers:
                continue
            if register not in RETURN_REGISTERS or any(
                use.function == caller and use.block not in loop_blocks for use in consumers
            ):
                return CallOutputDecision(False, tuple(counts))
            used += 1
        counts.append(used)
        if used > 2:
            return CallOutputDecision(False, tuple(counts))
    return CallOutputDecision(True, tuple(counts))
