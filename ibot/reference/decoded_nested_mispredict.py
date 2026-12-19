"""Lower the ordered members of admitted x86-64 fallthrough regions."""

from typing import NamedTuple

from . import mispredict as mp
from .decoded_liveness import EFLAGS, RSP, decoded_live_registers
from .decoded_module import DecodedBlock
from .decoded_region_rewrite import rewrite_decoded_region_head
from .guarded_block_layout import JCC, JMP
from .x86_shortening import Instruction, prime_operand_count


RBP = 52
# LLVM MC instruction descriptor flags.
PSEUDO = 1 << 3
BRANCH = 1 << 10
MEMORY_EFFECTS = (1 << 19) | (1 << 20)
UNCHECKED_MEMORY_FOLDS = object()
LOW_BYTE = {51: 2, 52: 8, 53: 5, 54: 11, 55: 18, 56: 19, 60: 64, **{r: r + 32 for r in range(119, 127)}}


class _StagedInstruction(NamedTuple):
    operation: Instruction | mp.AddressComputation
    effect: str
    previous_raw: int


def prime(row):
    return row.operands[:prime_operand_count(row.operands)]


def arm_restore_registers(body, widths, descriptors, aliases, live_at_join):
    """Find the block's restore slots in allocation order."""
    registers = {}
    for row in mp.instruction_prefix(body, JCC | JMP):
        if mp.simple_register_move(row) is not None:
            continue
        desc = descriptors[row.opcode]
        defined = set(desc.implicit_definitions)
        defined.update(reg for kind, reg in prime(row)[:desc.explicit_definitions] if kind == 1)
        for _, wide in mp.region_restore_candidates(defined, mp.TEMPORARY_GPR_CANDIDATES, aliases, widths, (live_at_join,)):
            registers[wide] = None
    return tuple(registers)


def _bypass_successors(entry, member, successors):
    """Find successors reachable along a path that bypasses this member's writes."""
    targets = set(successors[member])
    pending, visited = [entry], set()
    while pending and targets - visited:
        current = pending.pop()
        if current != member and current not in visited:
            visited.add(current)
            pending.extend(successors[current])
    return targets & visited


def terminal_jcc_index(block, opcode_flags):
    """Find the last real instruction when it is a conditional branch."""
    if len(block.successors) == 2:
        for index in range(len(block.code) - 1, -1, -1):
            opcode = block.code[index].opcode
            if not opcode_flags[opcode] & PSEUDO:
                return index if opcode in JCC else None
    return None


def lower_region_members(function, head, join, members, widths, descriptors, aliases, subregisters, opcode_flags,
                         memory_operands, *, live=None, options=mp.DEFAULT_OPTIONS,
                         memory_folds=UNCHECKED_MEMORY_FOLDS) -> tuple[Instruction, ...] | None:
    """Stage an admitted chain from the original CFG and liveness.

    Callers check instruction suitability and region size. The memory fold catalog
    supplies the set of opcodes eligible for address substitution.
    """
    original = (head, *members)
    labels = {block.label for block in original}
    conditional = {block.label: prime(block.code[index])[-1][1] for block in original
                   if (index := terminal_jcc_index(block, opcode_flags)) is not None}
    if head.label not in conditional:
        return None
    links = tuple((block.label, slot if block.label in conditional else 1, edge.target)
                  for block in original for slot, edge in enumerate(block.successors))
    order = mp.linear_region_order(head.label, join.label, links, labels)
    accepted, predicates = mp.linear_region_predicates(head.label, order, links, labels, conditional)
    if not accepted:
        return None
    predicates = dict(predicates)
    branches = {row.opcode for block in members for row in block.code if opcode_flags[row.opcode] & BRANCH}
    bodies = {block.label: mp.instruction_prefix(block.code, branches) for block in members}
    if live is None:
        live = decoded_live_registers(function, descriptors, aliases, subregisters)
    entry_live = {block.label: (live.before[block.label] or (live.live_out[block.label],))[0]
                  for block in function.blocks}
    accepted, _ = mp.region_flags_are_legal(head.label, join.label, links, entry_live, aliases[EFLAGS])
    if not accepted:
        return None
    spanning = frozenset().union(*(entry_live[label] | live.live_out[label] for label in order))
    pool = mp.TEMPORARY_GPR_CANDIDATES
    touched = set()
    top_slot = False
    for body in bodies.values():
        for row in body:
            desc = descriptors[row.opcode]
            touched.update(reg for kind, reg in prime(row) if kind == 1)
            touched.update((*desc.implicit_reads, *desc.implicit_definitions))
            top_slot |= bool(opcode_flags[row.opcode] & MEMORY_EFFECTS)
    exclusions = mp.region_spill_exclusions(touched, aliases, widths, RBP)

    scratch_slots = {}
    restore_slots = {label: {} for label in order}
    next_slot = int(top_slot)

    def reserve(slots, register):
        nonlocal next_slot
        if register not in slots:
            slots[register] = next_slot
            next_slot += 1

    def select_scratch(label, position):
        before = live.before[label]
        position_live = before[position] if before else live.live_out[label]
        register, spill = mp.select_region_scratch_register(position_live, spanning, pool, frozenset(),
                                                           exclusions, aliases[RBP])
        if spill:
            reserve(scratch_slots, register)
        return register

    staged = {}
    for label in order:
        operations = []
        previous_raw = 0
        for position, row in enumerate(bodies[label]):
            desc = descriptors[row.opcode]
            move = mp.simple_register_move(row)
            if move is not None:
                lowered = mp.lower_predicated_register_move(move.source, move.destination, widths, False)
                if lowered is None:
                    return None
                operations.append(_StagedInstruction(lowered, 'predicate', previous_raw))
                continue
            if opcode_flags[row.opcode] & MEMORY_EFFECTS:
                start = memory_operands.get(row.opcode)
                if start is None or tuple(kind for kind, _ in prime(row)[start:start + 5]) != (1, 2, 1, 2, 1):
                    return None
                scratch = select_scratch(label, position)
                if scratch is None:
                    return None
                if memory_folds is None:
                    raise RuntimeError('Branch conversion requires a verified memory fold catalog from the LLVM 19 x86 backend archive')
                if memory_folds is not UNCHECKED_MEMORY_FOLDS and row.opcode not in memory_folds:
                    return None
                address, row = mp.sanitize_memory_address(row, start, scratch)
                operations.append(_StagedInstruction(address, 'predicate', previous_raw))
            else:
                previous_raw = position
            effect = 'define' if EFLAGS in desc.implicit_definitions else 'copy'
            operations.append(_StagedInstruction(row, effect, previous_raw))
        staged[label] = operations

    successors = {block.label: tuple(edge.target for edge in block.successors) for block in function.blocks}
    for label in order:
        bypass = _bypass_successors(function.entry, label, successors)
        live_on_bypass = frozenset().union(*(entry_live[target] for target in bypass))
        for register in arm_restore_registers(bodies[label], widths, descriptors, aliases, live_on_bypass):
            reserve(restore_slots[label], register)

    flag_registers = {}
    for label in order:
        choices = mp.choose_flags_scratch_registers(entry_live[label], spanning, pool, exclusions, aliases[RBP])
        for register, spill in choices:
            if register is None:
                return None
            if spill:
                reserve(scratch_slots, register)
        flag_registers[label] = tuple(LOW_BYTE[register] for register, _ in choices)

    placements = {}
    for label in order:
        operations = staged[label]
        effects = tuple(row.effect for row in operations)
        if restore_slots[label]:
            effects += ('predicate',)
        placement = mp.flag_record_placement(effects, label in conditional)
        if placement is None:
            return None
        capture, reloads = placement
        for index in reloads:
            # The reload before block-local restores uses the last original instruction position.
            position = operations[index if index < len(operations) else -1].previous_raw
            if select_scratch(label, position) is None:
                return None
        placements[label] = capture, reloads

    # The stack gate counts the two records for each block-local slot.
    if not mp.stack_fits(2 * sum(map(len, restore_slots.values())), options):
        return None

    spill_count = next_slot - int(top_slot)
    flag_count = len(order) + len(conditional)
    _, bytes_ = mp.number_conversion_slots(spill_count, flag_count, top_slot)
    predicate_bytes = dict(zip(order, bytes_[:len(order)], strict=True))
    condition_labels = (head.label, *(label for label in order if label in conditional))
    condition_bytes = dict(zip(condition_labels, bytes_[len(order):], strict=True))
    frame = mp.conversion_frame_size(spill_count, flag_count, top_slot)
    enter, leave = mp.conversion_stack_moves(frame, RSP)

    lowered = [enter]
    lowered.extend(mp.lower_unconditional_spill(reg, False, slot, RSP) for reg, slot in scratch_slots.items())
    lowered.append(mp.lower_flag_capture(RSP, condition_bytes[head.label], conditional[head.label]))
    for label in order:
        predicate = predicate_bytes[label]
        accepted, flags = mp.lower_flag_computation(predicates[label], RSP, predicate, *flag_registers[label],
                                                   condition_bytes, predicate_bytes)
        if not accepted:
            return None
        lowered.extend(flags)
        restore_order = mp.register_slot_order(restore_slots[label])
        lowered.extend(mp.lower_unconditional_spill(reg, False, restore_slots[label][reg], RSP)
                       for reg in reversed(restore_order))
        capture, reloads = placements[label]
        for index, row in enumerate(staged[label]):
            if index in reloads:
                lowered.append(mp.lower_flag_reload(RSP, predicate))
            operation = row.operation
            if isinstance(operation, mp.AddressComputation):
                ok, selected = mp.lower_predicated_address(operation, frame, RSP, widths, 1)
                assert ok
                lowered.extend(selected)
            else:
                start = memory_operands.get(operation.opcode)
                lowered.append(mp.offset_stack_reference(operation, start, RSP, frame) or operation)
            if index == capture:
                lowered.append(mp.lower_flag_capture(RSP, condition_bytes[label], conditional[label]))
        if len(staged[label]) in reloads:
            lowered.append(mp.lower_flag_reload(RSP, predicate))
        for register in restore_order:
            spill = mp.lower_unconditional_spill(register, True, restore_slots[label][register], RSP)
            restore = mp.conditional_move_instruction(spill, 5)
            assert restore is not None
            lowered.append(restore)
    lowered.extend(mp.lower_unconditional_spill(reg, True, scratch_slots[reg], RSP) for reg in reversed(scratch_slots))
    return (*lowered, leave)


def plan_nested_region(function, head_label, _roots, widths, descriptors, aliases, subregisters, opcode_flags,
                       memory_operands, *, live=None, options=mp.DEFAULT_OPTIONS,
                       memory_folds=UNCHECKED_MEMORY_FOLDS) -> DecodedBlock | None:
    """Plan the new head of an admitted two-block fallthrough region on the original function."""
    blocks = {block.label: block for block in function.blocks}
    head = blocks[head_label]
    terminal = terminal_jcc_index(head, opcode_flags)
    if terminal is None:
        return None
    taken, fallthrough = head.successors
    join, first = blocks[taken.target], blocks[fallthrough.target]
    targets = tuple(edge.target for edge in first.successors)
    if len(targets) == 2:
        if targets[0] != join.label or terminal_jcc_index(first, opcode_flags) is None:
            return None
        targets = targets[1:]
    if len(targets) != 1:
        return None
    second = blocks[targets[0]]
    if len({head.label, join.label, first.label, second.label}) != 4:
        return None
    if tuple(edge.target for edge in second.successors) != (join.label,):
        return None

    lowered = lower_region_members(function, head, join, (first, second), widths, descriptors, aliases, subregisters,
                                   opcode_flags, memory_operands, live=live, options=options, memory_folds=memory_folds)
    if lowered is None:
        return None
    return rewrite_decoded_region_head(head, join.label, lowered, terminal)
