"""Sequential policy for the Intel x86 prefetch pass."""

from collections.abc import Mapping
from dataclasses import replace
from typing import NamedTuple

from .decoded_module import DecodedFunction
from .x86_shortening import Instruction


PREFETCH_OPCODES = frozenset((
    "PREFETCHIT0", "PREFETCHIT1", "PREFETCHNTA", "PREFETCHT0", "PREFETCHT1", "PREFETCHT2",
    "PREFETCHW", "PREFETCHWT1",
))
PREFETCH_ADDRESS_BASE = 0x140000000


class PrefetchPolicy(NamedTuple):
    """Native decision strings, signed displacements, and optional block address strings."""

    decisions: tuple[str, ...] = ()
    displacements: tuple[int, ...] = ()
    blocks: tuple[str, ...] = ()


class PrefetchPassResult(NamedTuple):
    functions: dict[int, DecodedFunction]
    modified_blocks: int
    removed_hints: int
    consumed_entries: int


def prefetch_block_address(function_rva: int, block_offset: int) -> str:
    """Format the pass's canonical block address independently of the image placement."""
    return f"{PREFETCH_ADDRESS_BASE + function_rva + block_offset:x}"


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


def apply_decoded_prefetch(functions: Mapping[int, DecodedFunction], offsets: Mapping[int, int],
                           policy: PrefetchPolicy) -> PrefetchPassResult:
    """Apply one shared policy cursor in original address and block ownership order."""
    output = dict(functions)
    selected = frozenset(policy.blocks)
    modified = removed = cursor = 0
    for rva in sorted(functions):
        function = functions[rva]
        blocks = []
        for block in function.blocks:
            included = not selected or prefetch_block_address(rva, offsets[block.label]) in selected
            code, cursor, changed = rewrite_prefetch_block(block.code, policy.decisions, policy.displacements, cursor,
                                                          selected=included)
            if changed:
                modified += 1
                removed += len(block.code) - len(code)
                block = replace(block, code=code)
            blocks.append(block)
        rewritten = tuple(blocks)
        if rewritten != function.blocks:
            output[rva] = replace(function, blocks=rewritten)
    return PrefetchPassResult(output, modified, removed, cursor)
