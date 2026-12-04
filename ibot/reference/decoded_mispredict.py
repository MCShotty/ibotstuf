"""Reconstruct size, register restoration and lowering decisions for profiled x86 branches."""

from functools import cache

from . import mispredict as mp
from .control_flow import EdgeKind
from .decoded_liveness import EFLAGS
from .decoded_module import X86_NOPS
from .decoded_nested_mispredict import (MEMORY_EFFECTS, UNCHECKED_MEMORY_FOLDS, arm_restore_registers,
                                       lower_region_members, prime, terminal_jcc_index)
from .decoded_region_rewrite import apply_region_rewrites, rewrite_decoded_region_head
from .guarded_block_layout import JCC, JMP
from .inline_module import is_tail_call
from .loop_analysis import block_postdominators


RSP = 61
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
    conditions = {label: prime(block.code[index])[-1][1] for label, block in blocks.items()
                  if (index := terminal_jcc_index(block, flags)) is not None}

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


def conditional_blocks(function, head_label, opcode_flags):
    blocks = {b.label: b for b in function.blocks}
    head = blocks[head_label]
    if terminal_jcc_index(head, opcode_flags) is None:
        raise NotImplementedError('Expected a conditional region head')
    taken, fall = head.successors
    if taken.kind != EdgeKind.TAKEN or fall.kind != EdgeKind.FALLTHROUGH or len({head_label, taken.target, fall.target}) != 3:
        raise NotImplementedError('Unverified outgoing edges of a conditional region')
    return blocks, head, blocks[taken.target], blocks[fall.target]


def lower_single_arm(function, head_label, roots, widths, descriptors, aliases, subregisters, opcode_flags,
                     memory_operands, *, live=None, options=mp.DEFAULT_OPTIONS, memory_folds=UNCHECKED_MEMORY_FOLDS):
    """Return the head, interior block, join and lowered instructions for a single-arm region."""
    _, head, taken, fall = conditional_blocks(function, head_label, opcode_flags)
    if len(taken.successors) == 1 and taken.successors[0].target == fall.label:
        # Intel's final lowering rejects the bare Jcc predicate of a taken arm.
        return None
    if len(fall.successors) != 1 or fall.successors[0].target != taken.label:
        raise NotImplementedError('Expected a one-block conditional arm')
    arm, join = fall, taken
    for row in mp.instruction_prefix(arm.code, JCC | JMP):
        name = row.opcode
        rejection = instruction_rejection(row, roots, descriptors[name], opcode_flags[name], memory_operands.get(name),
                                          tail_call=is_tail_call(row))
        if rejection is not None:
            return None
    lowered = lower_region_members(function, head, join, (arm,), widths, descriptors, aliases, subregisters,
                                   opcode_flags, memory_operands, live=live, options=options, memory_folds=memory_folds)
    return (head, arm, join, lowered) if lowered is not None else None


def convert_profiled_arm(function, head_label, roots, widths, descriptors, aliases, subregisters, opcode_flags,
                         memory_operands, *, memory_folds=UNCHECKED_MEMORY_FOLDS):
    _, _, taken, fall = conditional_blocks(function, head_label, opcode_flags)
    if len(taken.successors) == len(fall.successors) == 1 and taken.successors[0].target == fall.successors[0].target:
        return function  # The taken block of a diamond also requires a bare Jcc predicate.
    conversion = lower_single_arm(function, head_label, roots, widths, descriptors, aliases, subregisters,
                                  opcode_flags, memory_operands, memory_folds=memory_folds)
    if conversion is None:
        return function
    head, _, join, lowered = conversion
    converted = rewrite_decoded_region_head(head, join.label, lowered, terminal_jcc_index(head, opcode_flags))
    return apply_region_rewrites(function, {head.label: converted}).function
