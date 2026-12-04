"""Profile-selected block placement and ordinary fallthrough repair on decoded functions."""

from collections.abc import Callable, Mapping
from dataclasses import replace

from .alignment import AlignmentBlock, AlignmentOptions, select_block_alignments
from .block_order import ext_tsp_inputs, precise_tsp_order
from .control_flow import EdgeKind, UNKNOWN_COUNT
from .decoded_module import DecodedFunction
from .ext_tsp import solve_ext_tsp
from .inline_traversal import InlineInstruction
from .x86_shortening import Instruction


SYMBOL = 5
DEFAULT_PRECISE_MAX_BLOCKS = 10


def decoded_block_alignments(function: DecodedFunction, instruction_size: Callable[[Instruction], int], *,
                             has_cfg: bool = True, options: AlignmentOptions = AlignmentOptions()) -> dict[int, tuple[int, int]]:
    """Select boundaries and padding limits in the final physical order of the decoded blocks."""
    blocks = {b.label: b for b in function.blocks}
    previous_edges, profile = (), []
    for label in function.layout:
        block = blocks[label]
        incoming = next((e.samples for e in previous_edges if e.target == label), None)
        profile.append(AlignmentBlock(block.count, tuple(map(instruction_size, block.code)), incoming))
        previous_edges = block.successors
    choices = select_block_alignments(profile, function.count, function.profile_quality, has_cfg, options)
    return {label: choice for label, choice in zip(function.layout, choices, strict=True) if choice is not None}


def block_order_method(function: DecodedFunction, *, minimum_count: int = 0,
                       precise_max_blocks: int = DEFAULT_PRECISE_MAX_BLOCKS) -> str | None:
    """Select Intel's profiled block-order solver from the function fields at pass entry."""
    if (not function.translatable or function.state != 2 or function.excluded or
            function.count == UNKNOWN_COUNT or function.count < minimum_count or function.profile_quality != 1.0):
        return None
    return 'precise' if len(function.layout) <= precise_max_blocks else 'extended'


def place_profiled_blocks(function: DecodedFunction, describe: Callable[[Instruction], InlineInstruction], *,
                          precise_max_blocks: int = DEFAULT_PRECISE_MAX_BLOCKS, minimum_count: int = 0) -> DecodedFunction:
    """Apply the solver selected by the function filter and the inclusive block-count threshold."""
    method = block_order_method(function, minimum_count=minimum_count, precise_max_blocks=precise_max_blocks)
    if method is None:
        return function
    owned = function.control_flow()
    blocks = {b.label: b for b in owned.blocks}
    graph = replace(owned, blocks=tuple(blocks[label] for label in function.layout))
    if method == 'precise':
        layout = precise_tsp_order(graph)
    else:
        by_label = {b.label: b for b in function.blocks}
        sizes, counts = [], []
        for label in function.layout:
            block = by_label[label]
            sizes.append(sum(i.size for i in map(describe, block.code) if not i.pseudo))
            counts.append(block.count)
        solution = solve_ext_tsp(ext_tsp_inputs(graph, sizes, counts))
        layout = tuple(function.layout[i] for i in solution.order)
    return replace(function, layout=layout) if layout != function.layout else function


def repair_fallthroughs(function: DecodedFunction, symbols: Mapping[int, int]) -> DecodedFunction:
    """Repair a zero- or one-successor block after layout, using its logical destination and block symbol."""
    following = dict(zip(function.layout, (*function.layout[1:], None), strict=True))
    repaired = []
    for block in function.blocks:
        if (block.dynamic_branch or len(block.successors) != 1
                or block.successors[0].kind not in (EdgeKind.FALLTHROUGH, EdgeKind.JUMP)):
            repaired.append(block)
            continue
        target = block.successors[0].target
        code = block.code
        old = code[-1] if code and code[-1].opcode in ("JMP_1", "JMP_4") else None
        if following[block.label] == target:
            if old is not None:
                code = code[:-1]
        else:
            # The inliner gives new blocks their label as their MC symbol.
            operand = (SYMBOL, symbols.get(target, target))
            if old is None:
                code = (*code, Instruction("JMP_1", 0, 0, (operand,)))
            elif old.operands[0] != operand:
                code = (*code[:-1], old._replace(operands=(operand, *old.operands[1:])))
        repaired.append(replace(block, code=code) if code != block.code else block)
    blocks = tuple(repaired)
    return replace(function, blocks=blocks) if blocks != function.blocks else function
