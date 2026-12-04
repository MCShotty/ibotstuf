"""Select natural loops for Intel's optional non-temporal store pass."""

from collections.abc import Mapping
from typing import NamedTuple

from .control_flow import UNKNOWN_COUNT
from .decoded_module import DecodedFunction
from .loop_analysis import LoopAnalysis, analyze_natural_loops


NTSTORE_COUNT_THRESHOLD = 100_000
MOVE_OPCODES = range(0x2E8A, 0x2E92)
ARITHMETIC_OPCODES = (range(0x4E6, 0x50A), range(0x130B, 0x131F), range(0x203, 0x29F), range(0x1216, 0x12B2))
STORE_OPCODES = {"VMOVDQUmr": "VMOVNTDQmr", "VMOVDQUYmr": "VMOVNTDQYmr"}


class NtStoreLoop(NamedTuple):
    header: int
    register: int
    rewrites: tuple[tuple[int, str], ...]


class NtStorePlan(NamedTuple):
    analysis: LoopAnalysis
    attempted: tuple[int, ...]
    selected: tuple[NtStoreLoop, ...]


def _select_block(block, opcodes, flags):
    moves = []
    for index, instruction in enumerate(block.code):
        opcode = opcodes[instruction.opcode]
        if flags[instruction.opcode] & 0x400 or any(opcode in group for group in ARITHMETIC_OPCODES):
            continue
        if opcode not in MOVE_OPCODES:
            return None
        moves.append(index)
    if len(moves) < 2:
        return None
    register = block.code[moves[-1]].operands[0][1]
    rewrites = tuple((index, STORE_OPCODES[block.code[index].opcode])
                     for index in moves if block.code[index].opcode in STORE_OPCODES)
    return NtStoreLoop(block.label, register, rewrites)


def select_ntstore_loops(
    function: DecodedFunction, opcodes: Mapping[str, int], flags: Mapping[str, int],
    threshold: int = NTSTORE_COUNT_THRESHOLD,
) -> NtStorePlan:
    """Plan one native pass callback using original opcode IDs and descriptor flags."""
    blocks = {block.label: block for block in function.blocks}
    counts = {label: block.count for label, block in blocks.items()}
    analysis = analyze_natural_loops(function.control_flow(), counts, function.count, function.profile_quality)
    threshold &= 0xFFFFFFFF
    attempted, selected = [], []
    pending = list(reversed(analysis.roots))
    while pending:
        loop = pending.pop()
        header = loop.blocks[0]
        attempted.append(header)
        pending.extend(reversed(loop.children))
        if len(loop.blocks) == 1 and (counts[header] & UNKNOWN_COUNT) >= threshold:
            candidate = _select_block(blocks[header], opcodes, flags)
            if candidate is not None:
                selected.append(candidate)
    return NtStorePlan(analysis, tuple(attempted), tuple(selected))
