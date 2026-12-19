"""Repair ordinary x86 branches in physical block and fragment order."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import TYPE_CHECKING

from .branch_repair import repair_conditional
from .control_flow import EdgeKind
from .x86_shortening import IMMEDIATE, Instruction


if TYPE_CHECKING:
    from .decoded_module import DecodedFunction


SYMBOL = 5
JCC = {"JCC_1", "JCC_4"}
JMP = {"JMP_1", "JMP_4"}


def fix_guarded_branches(function: DecodedFunction, symbols: Mapping[int, int] | None = None, *,
                         fragments: Mapping[int, int] | None = None) -> DecodedFunction:
    """Repair ordinary decoded branches with the supplied block symbols or their labels."""
    def symbol(target):
        return target if symbols is None else symbols.get(target, target)

    following = dict(zip(function.layout, (*function.layout[1:], None), strict=True))
    if fragments is None:
        fragments = dict.fromkeys(function.layout, 0)
    blocks = []
    for block in function.blocks:
        code, edges = block.code, block.successors
        if not block.dynamic_branch and len(edges) == 1 and edges[0].kind in (EdgeKind.FALLTHROUGH, EdgeKind.JUMP):
            if code and code[-1].opcode in JMP:
                code = code[:-1]
            target = edges[0].target
            kind = EdgeKind.FALLTHROUGH
            if following[block.label] != target or fragments[block.label] != fragments[target]:
                code += (Instruction("JMP_1", 0, 0, ((SYMBOL, symbol(target)),)),)
                kind = EdgeKind.JUMP
            edges = (replace(edges[0], kind=kind),)
        elif (not block.dynamic_branch and len(edges) == 2 and code
              and (edges[0].kind, edges[1].kind) == (EdgeKind.TAKEN, EdgeKind.FALLTHROUGH)):
            last = len(code) - 1 - int(code[-1].opcode in JMP)
            if last >= 0 and code[last].opcode in JCC:
                branch = code[last]
                decision = repair_conditional(branch.operands[1][1], *edges, source=block.label,
                                              next_block=following[block.label], fragments=fragments)
                operands = ((SYMBOL, symbol(decision.taken.target)), (IMMEDIATE, decision.condition), *branch.operands[2:])
                code = (*code[:last], branch._replace(operands=operands))
                if decision.jump_target is not None:
                    code += (Instruction("JMP_1", 0, 0, ((SYMBOL, symbol(decision.jump_target)),)),)
                edges = (decision.taken, decision.fallthrough)
        blocks.append(replace(block, code=code, successors=edges))
    return replace(function, blocks=tuple(blocks))
