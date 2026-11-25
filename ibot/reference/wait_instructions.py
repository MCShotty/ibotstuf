"""The original TPAUSE replacement on decoded x86 basic blocks."""

from typing import NamedTuple


class Instruction(NamedTuple):
    opcode: str
    flags: int
    location: int
    operands: tuple[tuple[int, int], ...]


def replace_first_tpause(block: tuple[Instruction, ...]) -> tuple[Instruction, ...]:
    """Replace the first TPAUSE with a fresh PAUSE at the same block position."""
    for index, instruction in enumerate(block):
        if instruction.opcode == "TPAUSE":
            return (*block[:index], Instruction("PAUSE", 0, 0, ()), *block[index + 1:])
    return block
