"""Models for profile-driven de-vectorization of decoded control flow."""

from collections.abc import Mapping, Sequence, Set

from .control_flow import Graph
from .x86_shortening import Instruction


DEFAULT_BLOCK_THRESHOLD = 10_000
ZERO_MOVES = frozenset(("MOV32ri", "MOV64ri32"))
ZERO_XORS = frozenset((
    "PXORrr", "VPXORDZ128rr", "VPXORDZ256rr", "VPXORDZrr", "VPXORQZ128rr", "VPXORQZ256rr", "VPXORQZrr",
    "VXORPDYrr", "VXORPDZ128rr", "VXORPDZ256rr", "VXORPDZrr",
    "VXORPSYrr", "VXORPSZ128rr", "VXORPSZ256rr", "VXORPSZrr", "XOR32rr", "XOR32rr_REV", "XORPDrr", "XORPSrr",
))
REGISTER_OPERAND = 1


def one_sided_branch_index(
    samples: int,
    conditional_instructions: Sequence[bool],
    edge_counts: tuple[int, int],
    threshold: int = DEFAULT_BLOCK_THRESHOLD,
) -> int | None:
    """Find the first conditional instruction with exactly one nonzero edge count."""
    first, second = edge_counts
    if samples < threshold or bool(first) == bool(second):
        return None
    return next((index for index, conditional in enumerate(conditional_instructions) if conditional), None)


def dominator_cold_edge_index(
    samples: int,
    conditional_instructions: Sequence[bool],
    edge_counts: tuple[int, int],
    successor_counts: tuple[int, int],
    threshold: int = DEFAULT_BLOCK_THRESHOLD,
) -> int | None:
    """Find the first zero-count destination of a one-sided dominator branch."""
    if 0 not in successor_counts or one_sided_branch_index(samples, conditional_instructions, edge_counts, threshold) is None:
        return None
    return successor_counts.index(0)


def linear_merge_candidate(graph: Graph, exception_states: Mapping[int, int]) -> tuple[int, int] | None:
    """Select the first block that can be appended to its sole predecessor."""
    successors = {block.label: block.successors for block in graph.blocks}
    incoming: dict[int, list[int]] = {block.label: [] for block in graph.blocks}
    for source, edges in successors.items():
        for edge in edges:
            incoming[edge.target].append(source)
    for block in graph.blocks:
        if len(block.successors) != 1 or len(incoming[block.label]) != 1:
            continue
        predecessor, = incoming[block.label]
        if len(successors[predecessor]) == 1 and exception_states[predecessor] == exception_states[block.label]:
            return predecessor, block.label
    return None


def zero_definition(opcode: str, operands: Sequence[tuple[int, int]]) -> tuple[bool, int]:
    """Return the native classification and the register it records for motion."""
    if opcode in ZERO_MOVES:
        return operands[1][1] == 0, operands[0][1]
    if opcode in ZERO_XORS:
        return operands[1][1] == operands[2][1], operands[1][1]
    return False, 0


def deferred_zero_indices(instructions: Sequence[Instruction], aliases: Mapping[int, Set[int]]) -> tuple[int, ...]:
    """Select zero definitions whose recorded register is absent from later explicit operands."""
    live: set[int] = set()
    deferred = []
    for index in range(len(instructions) - 1, -1, -1):
        row = instructions[index]
        matched, register = zero_definition(row.opcode, row.operands)
        if matched and register not in live:
            deferred.append(index)
        for kind, value in row.operands:
            if kind == REGISTER_OPERAND and value:
                live.update(aliases[value])
    return tuple(reversed(deferred))
