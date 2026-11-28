"""Register liveness refinements for decoded instructions."""

from collections.abc import Mapping, Set


def refine_live_registers(
    live: Set[int],
    register_count: int,
    full_width_gprs: Set[int],
    subregisters: Mapping[int, Set[int]],
    aliases: Mapping[int, Set[int]],
) -> frozenset[int]:
    """Drop unsupported wide-GPR marks, then restore aliases of the surviving registers."""
    refined = set(live)
    for register in sorted(refined & full_width_gprs):
        if not refined.intersection(subregisters[register]):
            refined.remove(register)
    expanded = set().union(*(aliases[register] for register in refined if register))
    return frozenset(refined | {register for register in expanded if register < register_count})
