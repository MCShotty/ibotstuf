"""Opcode selection for the Intel x86 instruction shortener."""

from collections.abc import Mapping, Sequence
from typing import NamedTuple


SHORT_BRANCH_OPCODES = {
    "JCC_2": "JCC_1",
    "JCC_4": "JCC_1",
    "JMP_2": "JMP_1",
    "JMP_4": "JMP_1",
}
IMMEDIATE = 2
ANNOTATION_MARKER = 6


class Instruction(NamedTuple):
    opcode: str
    flags: int
    location: int
    operands: tuple[tuple[int, int], ...]


def prime_operand_count(operands: Sequence[tuple[int, int]]) -> int:
    """Count the operands before a marker and its immediate annotations."""
    for index in range(len(operands) - 1, -1, -1):
        kind, _ = operands[index]
        if kind == ANNOTATION_MARKER:
            return index
        if kind != IMMEDIATE:
            break
    return len(operands)


def last_prime_operand(operands: Sequence[tuple[int, int]]) -> tuple[int, int] | None:
    count = prime_operand_count(operands)
    return operands[count - 1] if count else None


def shorten_opcode(
    opcode: str,
    operands: Sequence[tuple[int, int]],
    short_immediates: Mapping[str, str],
    *,
    branch: bool = False,
) -> str:
    """Choose an opcode from typed MC operands with signed immediate values."""
    if branch:
        return SHORT_BRANCH_OPCODES.get(opcode, opcode)
    if opcode == "MOV64ri":
        short_opcode, bits = "MOV64ri32", 32
    else:
        short_opcode, bits = short_immediates.get(opcode, opcode), 8
    if short_opcode == opcode:
        return opcode
    last = last_prime_operand(operands)
    if last is None or last[0] != IMMEDIATE:
        return opcode
    limit = 1 << (bits - 1)
    return short_opcode if -limit <= last[1] < limit else opcode
