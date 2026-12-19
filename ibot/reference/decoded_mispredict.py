"""Reconstruct size, register restoration and lowering decisions for profiled x86 branches."""

from functools import cache
from typing import NamedTuple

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


class ScreeningFailure(NamedTuple):
    kind: str
    instruction: tuple[int, int, str, str] | None = None
    head_label: int | None = None


class ScreeningEvent(NamedTuple):
    kind: str
    label: int
    result: int | bool | None
    depth: int


class ScreenedRegion(NamedTuple):
    head: int
    failure: ScreeningFailure | None
    size: tuple[int, int] | None
    checks: tuple[tuple[int, int, str, str | None], ...]
    events: tuple[ScreeningEvent, ...]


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


def _region_data(function, flags):
    blocks = {block.label: block for block in function.blocks}
    successors = {label: tuple(edge.target for edge in block.successors) for label, block in blocks.items()}
    counts = {label: len(block.code) for label, block in blocks.items()}
    joins = {label: join for label, join in block_postdominators(function.blocks).items() if join is not None}
    conditions = {label: prime(block.code[index])[-1][1] for label, block in blocks.items()
                  if (index := terminal_jcc_index(block, flags)) is not None}
    return blocks, successors, joins, conditions, counts


def _instruction_checks(block, roots, descriptors, flags, memory_indices, tail_sites):
    for index, row in enumerate(block.code):
        name = row.opcode
        rejection = instruction_rejection(row, roots, descriptors[name], flags[name], memory_indices.get(name),
                                          tail_call=(block.label, index) in tail_sites or is_tail_call(row))
        yield block.label, index, name, rejection
        if rejection is not None:
            break


def region_decisions(function, candidates, tables, tail_sites=()):
    """Yield the first unsuitable instruction or the measured size of each isolated candidate."""
    roots, _, descriptors, _, _, flags, memory_indices = tables
    blocks, successors, joins, conditions, counts = _region_data(function, flags)

    @cache
    def block_rejection(label):
        checks = _instruction_checks(blocks[label], roots, descriptors, flags, memory_indices, tail_sites)
        return next((check for check in checks if check[-1] is not None), None)

    def unsuitable(label):
        nonlocal failure
        failure = block_rejection(label)
        return failure is not None

    for head in candidates:
        failure = None
        region = mp.build_nested_regions(head, successors, joins, conditions, unsuitable)
        size = measured_region_size(head, joins[head], successors, counts) if region.admitted else None
        yield head, failure, size


def screen_function_regions(function, candidates, tables, tail_sites=()):
    """Replay screening and sizing for eligible heads in their owned-block order.

    The two caches live for a function. Each candidate gets a fresh walk, and
    both a cached block and a cached head can carry an earlier instruction failure.
    """
    roots, _, descriptors, _, _, flags, memory_indices = tables
    blocks, successors, joins, conditions, counts = _region_data(function, flags)
    block_cache, head_origins = {}, {}
    checks, events = [], []
    depth = 0

    def note(kind, label, result):
        nonlocal depth
        if kind == 'entry':
            depth += 1
        events.append(ScreeningEvent(kind, label, result, depth))
        if kind == 'entry_return':
            depth -= 1

    def unsuitable(label):
        if label in block_cache:
            rejection = block_cache[label]
            note('cached_block', label, rejection is None)
        else:
            rejection = None
            for check in _instruction_checks(blocks[label], roots, descriptors, flags, memory_indices, tail_sites):
                checks.append(check)
                if check[-1] is not None:
                    rejection = check
            block_cache[label] = rejection
            note('block', label, rejection is None)
        return rejection is not None

    walk = mp.NestedRegionWalk(successors, joins, conditions, unsuitable, observe=note)
    for head in candidates:
        checks.clear()
        events.clear()
        admitted, _, _ = walk.walk(head)
        failure = None
        for kind, label, result, _ in events:
            if result is not False:
                continue
            if kind == 'cached_head':
                failure = ScreeningFailure(kind, head_origins[label], label)
            elif kind in ('block', 'cached_block'):
                failure = ScreeningFailure('instruction' if kind == 'block' else kind, block_cache[label])
            elif kind == 'entry_return':
                if failure is None:
                    failure = ScreeningFailure('structural', head_label=label)
                head_origins.setdefault(label, failure.instruction)
        size = measured_region_size(head, joins[head], successors, counts) if admitted else None
        yield ScreenedRegion(head, failure, size, tuple(checks), tuple(events))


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
