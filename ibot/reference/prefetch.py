"""Sequential policy for the Intel x86 prefetch pass."""

from .x86_shortening import Instruction


PREFETCH_OPCODES = frozenset((
    "PREFETCHIT0", "PREFETCHIT1", "PREFETCHNTA", "PREFETCHT0", "PREFETCHT1", "PREFETCHT2",
    "PREFETCHW", "PREFETCHWT1",
))


def rewrite_prefetch_block(
    instructions: tuple[Instruction, ...],
    decisions: tuple[str, ...],
    displacements: tuple[int, ...],
    cursor: int,
    selected: bool = True,
) -> tuple[tuple[Instruction, ...], int, bool]:
    if not selected:
        return instructions, cursor, False

    output = []
    modified = False
    for instruction in reversed(instructions):
        if instruction.opcode in PREFETCH_OPCODES:
            if not decisions:
                modified = True
                continue
            if cursor < len(decisions):
                index = cursor
                cursor += 1
                if decisions[index] == "true":
                    modified = True
                    continue
                if decisions[index] == "false":
                    operands = instruction.operands
                    displacement = (operands[3][0], displacements[index])
                    instruction = instruction._replace(operands=(*operands[:3], displacement, *operands[4:]))
                    modified = True
        output.append(instruction)
    return tuple(reversed(output)), cursor, modified
