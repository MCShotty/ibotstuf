"""Reconstruct size, register restoration and lowering decisions for profiled x86 branches."""

from dataclasses import replace
from functools import cache

from . import mispredict as mp
from .control_flow import Edge, EdgeKind
from .decoded_liveness import decoded_live_registers
from .decoded_module import X86_NOPS
from .guarded_block_layout import JCC
from .inline_module import is_tail_call
from .loop_analysis import block_postdominators
from .x86_shortening import prime_operand_count


RSP = 61
EFLAGS = 28
MEMORY_EFFECTS = (1 << 19) | (1 << 20)  # LLVM descriptor bits for mayLoad and mayStore.
MEMORY_MOVES = frozenset(('MOV16rm', 'MOV32rm', 'MOV64rm', 'MOV8mr', 'MOV16mr', 'MOV32mr', 'MOV64mr'))
ADDRESS_MOVES = frozenset(('LEA16r', 'LEA32r', 'LEA64_32r', 'LEA64r'))
CONDITIONAL_MOVES = frozenset(mp.CONDITIONAL_MOVE_OPCODES.values())
SET_CONDITIONS = frozenset(('SETCCm', 'SETCCm_EVEX', 'SETCCr', 'SETCCr_EVEX'))
COMPARE_AND_TEST = frozenset("""
    CMP8i8 CMP8mi CMP8mi8 CMP8mr CMP8ri CMP8ri8 CMP8rm CMP8rr CMP8rr_REV
    CMP16i16 CMP16mi CMP16mi8 CMP16mr CMP16ri CMP16ri8 CMP16rm CMP16rr CMP16rr_REV
    CMP32i32 CMP32mi CMP32mi8 CMP32mr CMP32ri CMP32ri8 CMP32rm CMP32rr CMP32rr_REV
    CMP64i32 CMP64mi32 CMP64mi8 CMP64mr CMP64ri32 CMP64ri8 CMP64rm CMP64rr CMP64rr_REV
    TEST8i8 TEST8mi TEST8mr TEST8ri TEST8rr TEST16i16 TEST16mi TEST16mr TEST16ri TEST16rr
    TEST32i32 TEST32mi TEST32mr TEST32ri TEST32rr TEST64i32 TEST64mi32 TEST64mr TEST64ri32 TEST64rr
""".split())


def prime(row):
    return row.operands[:prime_operand_count(row.operands)]


def instruction_rejection(row, roots, descriptor, flags, memory_index, *, tail_call):
    """Return the first reason Intel excludes this instruction from a conversion region."""
    name, operands = row.opcode, prime(row)
    count = descriptor.explicit_definitions
    defined = {reg for kind, reg in operands[:count] if kind == 1}
    if any(roots[reg] == RSP for reg in defined):
        return 'stack pointer destination'

    address = operands[memory_index:memory_index + 5] if memory_index is not None else ()
    form = tuple(kind for kind, _ in address)
    valid_address = form in ((1, 2, 1, 2, 1), (1, 2, 1, 5, 1))
    if valid_address and address[3][0] == 5:
        return 'symbolic address'

    if mp.simple_register_move(row) is None:
        if name in X86_NOPS or name in MEMORY_MOVES:
            return None
        if name in ADDRESS_MOVES:
            if any(kind == 1 and reg and roots[reg] == RSP for kind, reg in operands):
                return 'stack pointer in LEA'
            return None
        if name in CONDITIONAL_MOVES:
            return 'conditional move'
        if flags & (1 << 7) or tail_call:
            return 'call or tail call'
        if flags & (1 << 5):
            return 'return'
        if flags & (1 << 11):
            return 'indirect branch'
        if flags & (1 << 10):
            return None

    if any(reg != EFLAGS for reg in descriptor.implicit_definitions):
        return 'implicit definition'
    if descriptor.implicit_reads and (name not in SET_CONDITIONS or any(reg != EFLAGS for reg in descriptor.implicit_reads)):
        return 'implicit read'
    if len(defined) > 1:
        return 'multiple destinations'
    if not defined and name not in COMPARE_AND_TEST:
        if not flags & (1 << 20):
            return 'no destination'
        if not valid_address:
            return 'invalid store address'
    if any(roots[reg] not in mp.TEMPORARY_GPR_CANDIDATES for reg in defined):
        return 'destination register'

    stack_inputs = sum(kind == 1 and reg != 0 and roots[reg] == RSP for kind, reg in operands[count:])
    if flags & MEMORY_EFFECTS:
        if not valid_address:
            return 'invalid memory address'
        if stack_inputs > 1:
            return 'repeated stack pointer input'
        if stack_inputs == 1 and address[0][1] != RSP:
            return 'stack pointer outside address base'
    elif stack_inputs:
        return 'stack pointer input'
    return None


def region_decisions(function, candidates, tables, tail_sites=()):
    """Yield the first unsuitable instruction or the measured size for each candidate."""
    roots, _, descriptors, _, _, flags, memory_indices = tables
    blocks = {block.label: block for block in function.blocks}
    successors = {k: tuple(edge.target for edge in b.successors) for k, b in blocks.items()}
    counts = {k: len(b.code) for k, b in blocks.items()}
    joins = {k: v for k, v in block_postdominators(function.blocks).items() if v is not None}
    conditions = {k: prime(row)[1][1] for k, b in blocks.items() if len(b.successors) == 2
                  for row in b.code[-2:] if row.opcode in JCC}

    @cache
    def block_rejection(label):
        for index, row in enumerate(blocks[label].code):
            name = row.opcode
            rejection = instruction_rejection(row, roots, descriptors[name], flags[name], memory_indices.get(name),
                                              tail_call=(label, index) in tail_sites or is_tail_call(row))
            if rejection is not None:
                return label, index, name, rejection
        return None

    def unsuitable(label):
        nonlocal failure
        failure = block_rejection(label)
        return failure is not None

    for head in candidates:
        failure = None
        region = mp.build_nested_regions(head, successors, joins, conditions, unsuitable)
        size = measured_region_size(head, joins[head], successors, counts) if region.admitted else None
        yield head, failure, size


def measured_region_size(head, join, successors, instruction_counts):
    """Count every interior visit and its complete instruction vector, including transfers."""
    instructions = blocks = 0
    for label in mp.walk_region_successors(head, join, successors):
        if label != head and label != join:
            instructions += instruction_counts[label]
            blocks += 1
    return instructions & mp.MASK32, blocks & mp.MASK32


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


def conditional_blocks(function, head_label):
    blocks = {b.label: b for b in function.blocks}
    head = blocks[head_label]
    if not head.code or head.code[-1].opcode not in JCC or len(head.successors) != 2:
        raise NotImplementedError('Expected a conditional region head')
    taken, fall = head.successors
    if taken.kind != EdgeKind.TAKEN or fall.kind != EdgeKind.FALLTHROUGH or len({head_label, taken.target, fall.target}) != 3:
        raise NotImplementedError('Unverified outgoing edges of a conditional region')
    return blocks, head, blocks[taken.target], blocks[fall.target]


def fallthrough_region(function, head_label):
    blocks, head, join, arm = conditional_blocks(function, head_label)
    predecessors = [b.label for b in function.blocks for edge in b.successors if edge.target == arm.label]
    if (arm.label in function.anchors
            or arm.label == function.entry or predecessors != [head_label]
            or len(arm.successors) != 1 or arm.successors[0].target != join.label):
        raise NotImplementedError('Unverified conditional region shape')
    return blocks, head, arm, join


def head_arm_predicate(head, arm):
    links = tuple((head.label, slot, edge.target) for slot, edge in enumerate(head.successors))
    accepted, predicates = mp.linear_region_predicates(head.label, (arm.label,), links, {head.label, arm.label}, {head.label})
    assert accepted
    return dict(predicates)[arm.label]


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
    inverse = head_arm_predicate(head, arm)
    accepted, flags = mp.lower_flag_computation(inverse, RSP, predicate_slot, 0, 0, {head_label: condition_slot}, {})
    restore = mp.conditional_move_instruction(mp.lower_unconditional_spill(saved, True, spill, RSP), 5)
    assert accepted and restore is not None
    lowered = (enter, mp.lower_flag_capture(RSP, condition_slot, condition), *flags,
               mp.lower_unconditional_spill(saved, False, spill, RSP), arithmetic,
               mp.lower_flag_reload(RSP, predicate_slot), *moves, restore, leave)
    return install_fallthrough_region(function, head, arm, join, lowered)


def integer_arm_address(row, descriptor, aliases, memory_operands, flags):
    """Locate a scalar address tuple or validate a register-only instruction copied into the arm."""
    operands = prime(row)
    if descriptor.implicit_reads or set(descriptor.implicit_definitions) - {EFLAGS}:
        raise NotImplementedError('Unverified implicit register effects in a conditional memory arm')
    if descriptor.explicit_definitions:
        if (descriptor.explicit_definitions != 1 or not operands or operands[0][0] != 1
                or not mp.TEMPORARY_GPR_CANDIDATES.intersection(aliases[operands[0][1]])):
            raise NotImplementedError('Unverified destination in a conditional memory arm')
    start = memory_operands.get(row.opcode)
    if start is not None:
        address = operands[start:start + 5]
        other = operands[:start] + operands[start + 5:]
        transfer = row.opcode.startswith(('MOV8', 'MOV16', 'MOV32', 'MOV64', 'MOVSX', 'MOVZX', 'LEA64'))
        arithmetic = row.opcode.startswith(('ADD', 'SUB', 'AND', 'OR', 'XOR')) and flags & MEMORY_EFFECTS == MEMORY_EFFECTS
        if (tuple(k for k, _ in address) != (1, 2, 1, 2, 1) or address[4][1] or len(other) != 1
                or not ((transfer and other[0][0] == 1) or (arithmetic and start == 0 and other[0][0] in (1, 2)))):
            raise NotImplementedError('Unverified effective address in a conditional memory arm')
        return start
    if (not row.opcode.startswith(('ADD', 'SUB', 'AND', 'SHR', 'MOVSX', 'MOVZX'))
            or descriptor.explicit_definitions != 1 or not all(k in (1, 2) for k, _ in operands)
            or any(k == 1 and not mp.TEMPORARY_GPR_CANDIDATES.intersection(aliases[r]) for k, r in operands)):
        raise NotImplementedError('Unverified register operation in a conditional memory arm')
    return None


def arm_restore_registers(body, widths, descriptors, aliases, live_at_join):
    """Find block-local save slots for original and copied instructions on one path to a join."""
    registers = {}
    for row in body:
        if row.opcode in JCC or row.opcode in ('JMP_1', 'JMP_4'):
            break
        if mp.simple_register_move(row) is not None:
            continue
        desc = descriptors[row.opcode]
        defined = set(desc.implicit_definitions)
        defined.update(r for k, r in prime(row)[:desc.explicit_definitions] if k == 1)
        for _, wide in mp.region_restore_candidates(defined, mp.TEMPORARY_GPR_CANDIDATES, aliases, widths, (live_at_join,)):
            registers[wide] = None
    return tuple(registers)


def convert_memory_arm(function, head_label, widths, descriptors, aliases, subregisters, opcode_flags, memory_operands):
    """Lower a conditional integer memory arm, including address spills and predicate reloads."""
    _, head, arm, join = fallthrough_region(function, head_label)
    body = arm.code[:-1] if arm.code[-1].opcode in ('JMP_1', 'JMP_4') else arm.code
    live = decoded_live_registers(function, descriptors, aliases, subregisters)
    if EFLAGS in live.before[join.label][0]:
        raise NotImplementedError('Unverified live flags at the exit of a conditional memory arm')
    pool = mp.TEMPORARY_GPR_CANDIDATES
    before = live.before[arm.label]
    spanning = before[0] | live.live_out[arm.label]
    frame_register = 52  # RBP
    touched = {r for row in body for k, r in prime(row) if k == 1}
    touched.update(r for row in body for r in (*descriptors[row.opcode].implicit_reads,
                                               *descriptors[row.opcode].implicit_definitions))
    exclusions = mp.region_spill_exclusions(touched, aliases, widths, frame_register)
    scratch_slots, restore_slots = {}, {}

    def reserve(slots, register):
        if register not in slots:
            # The first eight bytes of a memory region's frame are its substitute address.
            slots[register] = 1 + len(scratch_slots) + len(restore_slots)

    addresses, stack_operands, effects, first_effect = {}, [], [], []
    for i, row in enumerate(body):
        desc = descriptors[row.opcode]
        start = integer_arm_address(row, desc, aliases, memory_operands, opcode_flags[row.opcode])
        stack_operands.append(start)
        first_effect.append(len(effects))
        copied_effect = 'define' if EFLAGS in desc.implicit_definitions else 'copy'
        if start is None or row.opcode in ('LEA64r', 'LEA64_32r'):
            effects.append(copied_effect)
            continue
        scratch, spill = mp.select_region_scratch_register(before[i], spanning, pool, frozenset(), exclusions,
                                                           aliases[frame_register])
        if scratch is None:
            raise NotImplementedError('No address register available for this conditional memory arm')
        if spill:
            reserve(scratch_slots, scratch)
        addresses[i] = mp.sanitize_memory_address(row, start, scratch)
        # A predicated address consumes flags before the copied memory operation can change them.
        effects.extend(('predicate', copied_effect))

    for wide in arm_restore_registers(body, widths, descriptors, aliases, live.before[join.label][0]):
        reserve(restore_slots, wide)
    if not mp.stack_fits(2 * len(restore_slots)):
        return function
    flag_temps = mp.choose_flags_scratch_registers(before[0], spanning, pool, exclusions, aliases[frame_register])
    for register, spill in flag_temps:
        if register is None:
            raise NotImplementedError('No flag scratch register available for this conditional memory arm')
        if spill:
            reserve(scratch_slots, register)

    slot_count = len(scratch_slots) + len(restore_slots)
    _, (predicate, condition) = mp.number_conversion_slots(slot_count, 2, True)
    frame = mp.conversion_frame_size(slot_count, 2, True)
    enter, leave = mp.conversion_stack_moves(frame, RSP)
    inverse = head_arm_predicate(head, arm)
    accepted, flags = mp.lower_flag_computation(inverse, RSP, predicate, 0, 0, {head.label: condition}, {})
    assert accepted
    lowered = [enter]
    lowered.extend(mp.lower_unconditional_spill(r, False, slot, RSP) for r, slot in scratch_slots.items())
    lowered.extend((mp.lower_flag_capture(RSP, condition, prime(head.code[-1])[-1][1]), *flags))
    restore_order = mp.register_slot_order(restore_slots)
    lowered.extend(mp.lower_unconditional_spill(r, False, restore_slots[r], RSP) for r in reversed(restore_order))
    first_effect.append(len(effects))
    if restore_order:
        effects.append('predicate')
    _, reloads = mp.flag_record_placement(tuple(effects), False)
    for i, row in enumerate(body):
        if first_effect[i] in reloads:
            lowered.append(mp.lower_flag_reload(RSP, predicate))
        if i in addresses:
            address, access = addresses[i]
            ok, selected = mp.lower_predicated_address(address, frame, RSP, widths, 1)
            assert ok
            lowered.extend((*selected, access))
        else:
            lowered.append(mp.offset_stack_reference(row, stack_operands[i], RSP, frame) or row)
    if first_effect[-1] in reloads:
        lowered.append(mp.lower_flag_reload(RSP, predicate))
    for r in restore_order:
        restore = mp.conditional_move_instruction(mp.lower_unconditional_spill(r, True, restore_slots[r], RSP), 5)
        assert restore is not None
        lowered.append(restore)
    lowered.extend(mp.lower_unconditional_spill(r, True, scratch_slots[r], RSP) for r in reversed(scratch_slots))
    return install_fallthrough_region(function, head, arm, join, (*lowered, leave))


def convert_profiled_arm(function, head_label, roots, widths, descriptors, aliases, subregisters, opcode_flags, memory_operands):
    blocks, head, taken, arm = conditional_blocks(function, head_label)
    taken_only = len(taken.successors) == 1 and taken.successors[0].target == arm.label
    diamond = len(taken.successors) == len(arm.successors) == 1 and taken.successors[0].target == arm.successors[0].target
    if diamond:
        join = blocks[taken.successors[0].target]
        live = decoded_live_registers(function, descriptors, aliases, subregisters)
        at_join = live.before[join.label][0] if join.code else live.live_out[join.label]
        pairs = sum(len(arm_restore_registers(b.code, widths, descriptors, aliases, at_join)) for b in (taken, arm))
        if not mp.stack_fits(2 * pairs):
            return function
    if taken_only or diamond:
        # Both a taken-only arm and a two-arm diamond require the direct Jcc predicate on the taken block.
        predicate = head_arm_predicate(head, taken)
        assert predicate.operator == 'jcc'
        accepted, _ = mp.lower_flag_computation(predicate, RSP, 0, 0, 0, {}, {})
        if not accepted:
            return function
        raise NotImplementedError('Unverified lowering of a direct conditional predicate')
    if any(opcode_flags[row.opcode] & MEMORY_EFFECTS for row in arm.code):
        return convert_memory_arm(function, head_label, widths, descriptors, aliases, subregisters, opcode_flags, memory_operands)
    return convert_register_arm(function, head_label, roots, widths, descriptors)
