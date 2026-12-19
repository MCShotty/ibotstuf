"""Screen a decoded callee and collect its constant references for forward vectorization."""

from collections.abc import Collection, Mapping, Sequence
from typing import NamedTuple

from .decoded_call_promotion import annotation_value
from .rip_relative import rip_displacement_operand
from .vectorization import collect_abstract_groups
from .x86_shortening import Instruction


# MCInstrDesc::Flags as consumed by the x86 call and memory checks.
RETURN, CALL, MAY_LOAD, MAY_STORE = 1 << 5, 1 << 7, 1 << 19, 1 << 20


class CalleeScreen(NamedTuple):
    reason: str
    constants: tuple[int, ...]
    stopped_at: int | None = None

    @property
    def admitted(self) -> bool:
        return self.reason == "accepted"


def screen_callee(blocks: Sequence[Sequence[Instruction]], successors: Sequence[Sequence[int]],
                  predecessors: Sequence[Sequence[int]], flags: Mapping[str, int],
                  rip_targets: Mapping[int, int], *, previous: Sequence[int] = (),
                  alternate_entries: Collection[int] = ()) -> CalleeScreen:
    """Use owned block order and already-resolved RIP targets keyed by instruction location."""
    for block in blocks:
        for row in block:
            if flags[row.opcode] & CALL or any(annotation_value(row, tag) is not None for tag in (4, 5)):
                return CalleeScreen("call", tuple(previous), row.location)

    order = range(len(blocks))
    groups = collect_abstract_groups(successors, predecessors, order, alternate_entries)
    if any(len(group) != 1 or group[0] in predecessors[group[0]] for group in groups):
        return CalleeScreen("cycle", ())

    constants = []
    for block, outgoing in zip(blocks, successors, strict=True):
        has_return = False
        for row in block:
            descriptor = flags[row.opcode]
            if descriptor & MAY_STORE:
                return CalleeScreen("store", tuple(constants), row.location)
            if descriptor & MAY_LOAD:
                if rip_displacement_operand(row.operands) is None:
                    return CalleeScreen("non_rip_load", tuple(constants), row.location)
                constants.append(rip_targets[row.location])
            has_return |= bool(descriptor & RETURN)
        if not outgoing and not has_return:
            return CalleeScreen("missing_return", tuple(constants))
    reason = "accepted" if len(constants) == 16 else "constant_count"
    return CalleeScreen(reason, tuple(constants))
