"""Reconstruct a profiled single-arm x86 region containing register arithmetic."""

from dataclasses import replace

from . import mispredict as mp
from .control_flow import Edge, EdgeKind
from .guarded_block_layout import JCC
from .x86_shortening import prime_operand_count


RSP = 61
EFLAGS = 28


def prime(row):
    return row.operands[:prime_operand_count(row.operands)]


def read_on_a_path(blocks, start, register, roots, widths, descriptors):
    """Find a concrete use reachable before a whole-register overwrite or call."""
    pending, seen = [start], set()
    while pending:
        label = pending.pop()
        if label in seen:
            continue
        seen.add(label)
        block = blocks[label]
        for row in block.code:
            descriptor = descriptors[row.opcode]
            operands = prime(row)
            n = descriptor.explicit_definitions
            uses = (*descriptor.implicit_reads, *(v for k, v in operands[n:] if k == 1))
            if any(roots[v] == register for v in uses):
                return True
            definitions = (*descriptor.implicit_definitions, *(v for k, v in operands[:n] if k == 1))
            if any(roots[v] == register and widths[v] >= 4 for v in definitions) or row.opcode.startswith('CALL'):
                break
        else:
            pending.extend(e.target for e in block.successors)
    return False


def join_redefines_flags(block, descriptors):
    for row in block.code:
        effects = descriptors[row.opcode]
        if EFLAGS in effects.implicit_reads or row.opcode.startswith('CALL'):
            return False
        if EFLAGS in effects.implicit_definitions:
            return row.opcode.startswith(('CMP8', 'CMP16', 'CMP32', 'CMP64', 'TEST8', 'TEST16', 'TEST32', 'TEST64'))
    return False


def convert_register_arm(function, head_label, roots, widths, descriptors):
    """Lower one fallthrough arm with a live arithmetic destination and optional register move."""
    blocks = {b.label: b for b in function.blocks}
    head = blocks[head_label]
    taken, fall = head.successors
    arm = blocks[fall.target]
    join = blocks[taken.target]
    predecessors = [b.label for b in function.blocks for edge in b.successors if edge.target == arm.label]
    if (head.code[-1].opcode not in JCC or taken.kind != EdgeKind.TAKEN or fall.kind != EdgeKind.FALLTHROUGH
            or len({head_label, arm.label, join.label}) != 3 or arm.label in function.anchors
            or arm.label == function.entry or predecessors != [head_label]
            or len(arm.successors) != 1 or arm.successors[0].target != join.label
            or len(arm.code) not in (1, 2) or not join_redefines_flags(join, descriptors)):
        raise NotImplementedError('Unverified conditional region shape or flag liveness')

    arithmetic = arm.code[0]
    args = prime(arithmetic)
    effects = descriptors[arithmetic.opcode]
    if (len(args) != 3 or args[0][0] != 1 or args[1] != args[0] or args[2][0] != 2
            or effects.explicit_definitions != 1 or effects.implicit_reads or effects.implicit_definitions != (EFLAGS,)):
        raise NotImplementedError('Unverified arithmetic operands in the conditional arm')
    destination = args[0][1]
    saved = roots[destination]
    if (widths[destination] not in (4, 8) or saved not in mp.TEMPORARY_GPR_CANDIDATES
            or not read_on_a_path(blocks, join.label, saved, roots, widths, descriptors)):
        raise NotImplementedError('Unverified destination liveness in the conditional arm')

    moves = []
    if len(arm.code) == 2:
        move = mp.simple_register_move(arm.code[1])
        if (move is None or roots[move.destination] in (saved, RSP) or roots[move.source] == RSP):
            raise NotImplementedError('Unverified register move in the conditional arm')
        lowered = mp.lower_predicated_register_move(move.source, move.destination, widths, False)
        if lowered is None:
            raise NotImplementedError('Unverified width for a predicated register move')
        moves.append(lowered)

    (spill,), (predicate_slot, condition_slot) = mp.number_conversion_slots(1, 2, False)
    enter, leave = mp.conversion_stack_moves(mp.conversion_frame_size(1, 2, False), RSP)
    condition = prime(head.code[-1])[-1][1]
    inverse = mp.BranchPredicate('not', terms=(mp.BranchPredicate('jcc', head_label),))
    accepted, flags = mp.lower_flag_computation(inverse, RSP, predicate_slot, 0, 0, {head_label: condition_slot}, {})
    restore = mp.conditional_move_instruction(mp.lower_unconditional_spill(saved, True, spill, RSP), 5)
    assert accepted and restore is not None
    lowered = (enter, mp.lower_flag_capture(RSP, condition_slot, condition), *flags,
               mp.lower_unconditional_spill(saved, False, spill, RSP), arithmetic,
               mp.lower_flag_reload(RSP, predicate_slot), *moves, restore, leave)
    result = mp.rewrite_region_head(head.code, lowered, len(head.code) - 1, head.count)
    edge = Edge(join.label, EdgeKind.JUMP, result.count, result.misses)
    converted = replace(head, code=result.instructions, successors=(edge,))
    return replace(function, blocks=tuple(converted if b.label == head_label else b for b in function.blocks
                                          if b.label != arm.label),
                   layout=tuple(label for label in function.layout if label != arm.label))
