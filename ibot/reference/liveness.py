"""Register liveness refinements for decoded instructions."""

from collections.abc import Mapping, Set


def solve_liveness(blocks, exit_registers):
    """Solve backward liveness for blocks of (killed, generated) register sets."""
    outputs = [set() for _ in blocks]
    before = [[set() for _ in instructions] for instructions, _ in blocks]
    entries = [set() for _ in blocks]
    while True:
        previous = entries.copy()
        for i, (instructions, successors) in enumerate(blocks):
            live = set().union(*(previous[successor] for successor in successors)) if successors else set(exit_registers)
            outputs[i] = live
            for index in reversed(range(len(instructions))):
                killed, generated = instructions[index]
                live = (live - killed) | generated
                before[i][index] = live
            entries[i] = live
        if entries == previous:
            return outputs, before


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
