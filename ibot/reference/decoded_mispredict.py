"""Reconstruct profiled single-arm x86 branch conversions."""

from dataclasses import replace

from . import mispredict as mp
from .control_flow import Edge, EdgeKind
from .decoded_liveness import decoded_live_registers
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


def fallthrough_region(function, head_label):
    blocks = {b.label: b for b in function.blocks}
    head = blocks[head_label]
    taken, fall = head.successors
    arm = blocks[fall.target]
    join = blocks[taken.target]
    predecessors = [b.label for b in function.blocks for edge in b.successors if edge.target == arm.label]
    if (head.code[-1].opcode not in JCC or taken.kind != EdgeKind.TAKEN or fall.kind != EdgeKind.FALLTHROUGH
            or len({head_label, arm.label, join.label}) != 3 or arm.label in function.anchors
            or arm.label == function.entry or predecessors != [head_label]
            or len(arm.successors) != 1 or arm.successors[0].target != join.label):
        raise NotImplementedError('Unverified conditional region shape')
    return blocks, head, arm, join


def install_fallthrough_region(function, head, arm, join, lowered):
    result = mp.rewrite_region_head(head.code, tuple(lowered), len(head.code) - 1, head.count)
    edge = Edge(join.label, EdgeKind.JUMP, result.count, result.misses)
    converted = replace(head, code=result.instructions, successors=(edge,))
    return replace(function, blocks=tuple(converted if b.label == head.label else b for b in function.blocks
                                          if b.label != arm.label),
                   layout=tuple(label for label in function.layout if label != arm.label))


def convert_register_arm(function, head_label, roots, widths, descriptors):
    """Lower one fallthrough arm with a live arithmetic destination and optional register move."""
    blocks, head, arm, join = fallthrough_region(function, head_label)
    if len(arm.code) not in (1, 2) or not join_redefines_flags(join, descriptors):
        raise NotImplementedError('Unverified register arm or flag liveness')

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
    return install_fallthrough_region(function, head, arm, join, lowered)


def convert_memory_arm(function, head_label, widths, descriptors, aliases, subregisters):
    """Predicate integer loads and stores in a flag-preserving arm with an available address register."""
    _, head, arm, join = fallthrough_region(function, head_label)
    body = arm.code[:-1] if arm.code[-1].opcode in ('JMP_1', 'JMP_4') else arm.code
    live = decoded_live_registers(function, descriptors, aliases, subregisters)
    if EFLAGS in live.before[join.label][0]:
        raise NotImplementedError('Unverified live flags at the exit of a conditional memory arm')
    pool = mp.TEMPORARY_GPR_CANDIDATES
    spanning = live.before[arm.label][0] | live.live_out[arm.label]
    frame_aliases = aliases[52]  # RBP
    flags_scratch = mp.choose_flags_scratch_registers(live.before[arm.label][0], spanning, pool,
                                                      frozenset(), frame_aliases)
    if any(spilled or register is None for register, spilled in flags_scratch):
        raise NotImplementedError('Unverified flag scratch spills in a conditional memory arm')

    defined, addresses = set(), {}
    for i, row in enumerate(body):
        operands = prime(row)
        desc = descriptors[row.opcode]
        if desc.implicit_reads or desc.implicit_definitions:
            raise NotImplementedError('Unverified implicit register effects in a conditional memory arm')
        start = 0 if row.opcode.endswith('mr') else 1
        if (len(operands) != 6 or tuple(k for k, _ in operands[start:start+5]) != (1, 2, 1, 2, 1)
                or operands[start+4][1] or operands[5 if start == 0 else 0][0] != 1):
            raise NotImplementedError('Unverified effective address in a conditional memory arm')
        if desc.explicit_definitions:
            register = operands[0][1]
            if desc.explicit_definitions != 1 or not pool.intersection(aliases[register]):
                raise NotImplementedError('Unverified destination in a conditional memory arm')
            defined.add(register)
        if row.opcode in ('LEA64r', 'LEA64_32r'):
            continue
        if not row.opcode.startswith(('MOV8', 'MOV16', 'MOV32', 'MOV64', 'MOVSX', 'MOVZX')):
            raise NotImplementedError('Unverified memory operation in a conditional arm')
        scratch, spill = mp.select_region_scratch_register(live.before[arm.label][i], spanning, pool,
                                                           frozenset(), frozenset(), frame_aliases)
        if scratch is None or spill:
            raise NotImplementedError('Unverified address scratch spill in a conditional memory arm')
        addresses[i] = mp.sanitize_memory_address(row, start, scratch)
    saved = {wide for _, wide in mp.region_restore_candidates(defined, pool, aliases, widths,
                                                               (live.before[join.label][0],))}
    if not addresses or len(saved) > 1:
        raise NotImplementedError('Unverified register save order in a conditional memory arm')

    slots, (predicate, condition) = mp.number_conversion_slots(len(saved), 2, True)
    frame = mp.conversion_frame_size(len(saved), 2, True)
    enter, leave = mp.conversion_stack_moves(frame, RSP)
    inverse = mp.BranchPredicate('not', terms=(mp.BranchPredicate('jcc', head.label),))
    accepted, flags = mp.lower_flag_computation(inverse, RSP, predicate, 0, 0, {head.label: condition}, {})
    assert accepted
    lowered = [enter, mp.lower_flag_capture(RSP, condition, prime(head.code[-1])[-1][1]), *flags]
    saves = tuple(zip(sorted(saved), slots[1:], strict=True))
    lowered.extend(mp.lower_unconditional_spill(r, False, slot, RSP) for r, slot in saves)
    for i, row in enumerate(body):
        if i in addresses:
            address, access = addresses[i]
            ok, selected = mp.lower_predicated_address(address, frame, RSP, widths, 1)
            assert ok
            lowered.extend((*selected, access))
        else:
            lowered.append(mp.offset_stack_reference(row, 1, RSP, frame) or row)
    for r, slot in saves:
        restore = mp.conditional_move_instruction(mp.lower_unconditional_spill(r, True, slot, RSP), 5)
        assert restore is not None
        lowered.append(restore)
    return install_fallthrough_region(function, head, arm, join, (*lowered, leave))


def convert_profiled_arm(function, head_label, roots, widths, descriptors, aliases, subregisters, opcode_flags):
    _, _, arm, _ = fallthrough_region(function, head_label)
    if any(opcode_flags[row.opcode] & 0x180000 for row in arm.code):  # LLVM mayLoad or mayStore
        return convert_memory_arm(function, head_label, widths, descriptors, aliases, subregisters)
    return convert_register_arm(function, head_label, roots, widths, descriptors)
