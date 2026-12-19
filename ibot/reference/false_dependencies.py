"""Reference rules for Intel's false-dependency breaker."""

from collections import deque
from collections.abc import Iterable, Mapping, Sequence, Set
from dataclasses import dataclass
from enum import Enum
from itertools import chain
from typing import NamedTuple

from .x86_shortening import IMMEDIATE, Instruction, prime_operand_count


REGISTER, SYMBOL = 1, 5
REPEAT_PREFIX = 8
ZEROING_XOR_OPCODES = frozenset({"XOR16rr", "XOR32rr", "XOR64rr"})
STACK_UNREACHABLE, STACK_CONFLICT = -(1 << 31), (1 << 31) - 1
STACK_OPCODE_ADJUSTMENTS = {
    **{opcode: -2 for opcode in (
        "PUSH16i", "PUSH16i8", "PUSH16r", "PUSH16rmm", "PUSH16rmr", "PUSHA16", "PUSHCS16", "PUSHDS16",
        "PUSHES16", "PUSHF16", "PUSHFS16", "PUSHGS16", "PUSHSS16",
    )},
    **{opcode: -4 for opcode in (
        "PUSH32i", "PUSH32i8", "PUSH32r", "PUSH32rmm", "PUSH32rmr", "PUSHA32", "PUSHCS32", "PUSHDS32",
        "PUSHES32", "PUSHF32", "PUSHFS32", "PUSHGS32", "PUSHSS32",
    )},
    **{opcode: -8 for opcode in (
        "PUSH64i32", "PUSH64i8", "PUSH64r", "PUSH64rmm", "PUSH64rmr", "PUSHF64", "PUSHFS64", "PUSHGS64",
    )},
    **{opcode: 2 for opcode in (
        "POP16r", "POP16rmm", "POP16rmr", "POPA16", "POPDS16", "POPES16", "POPF16", "POPFS16", "POPGS16", "POPSS16",
    )},
    **{opcode: 4 for opcode in (
        "POP32r", "POP32rmm", "POP32rmr", "POPA32", "POPDS32", "POPES32", "POPF32", "POPFS32", "POPGS32", "POPSS32",
    )},
    **{opcode: 8 for opcode in ("POP64r", "POP64rmm", "POP64rmr", "POPF64", "POPFS64", "POPGS64")},
}
STACK_LOAD_WIDTHS = {
    **{f"MOV{8 * width}rm": width for width in (1, 2, 4, 8)},
    **{f"{prefix}MOV{kind}rm": 16 for prefix in ("", "V") for kind in ("APS", "UPS")},
    **{f"VCVTSI2S{kind}rm{suffix}": 4 for kind in ("D", "S") for suffix in ("", "_Int")},
}
STACK_STORE_WIDTHS = {
    **{f"MOV{8 * width}mr": width for width in (1, 2, 4, 8)},
    **{f"MOV{8 * width}mi": width for width in (1, 2, 4)},
    **{f"{prefix}MOV{kind}mr": 16 for prefix in ("", "V") for kind in ("APS", "UPS")},
}
DEPENDENCY_GPRS = ("RAX", "RBX", "RBP", "RSI", "RDI", "RDX", "RCX", *(f"R{i}" for i in range(8, 16)))
DEPENDENCY_VECTOR_REGISTERS = tuple(f"ZMM{i}" for i in range(16))
MASK32 = (1 << 32) - 1
SCALAR_MERGE_WIDTHS = {
    f"VCVTSI2S{kind}{form}": width
    for kind, width in (("D", 64), ("S", 32))
    for form in ("rm", "rm_Int", "rr", "rr_Int")
}


@dataclass(frozen=True)
class FalseDependencyOptions:
    min_execution_count: int = 10_000
    min_chain_reduction: int = 15
    max_iterations: int = 65_536
    no_register_recovery: bool = False


DEFAULT_OPTIONS = FalseDependencyOptions()


class LaneRange(NamedTuple):
    operand: int
    begin: int
    end: int


class LaneDefinition(NamedTuple):
    target: LaneRange
    sources: tuple[LaneRange, ...]
    copy: bool


class StackFlowPoint(NamedTuple):
    sources: tuple[int, ...]
    successors: tuple[int, ...]
    adjustment: int | None


class StackReference(NamedTuple):
    offset: int
    width: int
    store: bool
    immediate: bool
    value: int


class DependencyDefinition(NamedTuple):
    position: tuple[int, int] = (0, 0)
    hot: frozenset[tuple[int, int]] = frozenset()
    cold: frozenset[tuple[int, int]] = frozenset()


class DependencyState(NamedTuple):
    block: int
    registers: Mapping[int, DependencyDefinition]
    stack: Mapping[int, DependencyDefinition]


class DependencyPredecessor(NamedTuple):
    count: int
    block: int
    at_block_end: bool
    state: DependencyState


class DependencyFlowPoint(NamedTuple):
    block: int
    count: int
    at_block_end: bool
    predecessors: tuple[int, ...]
    successors: tuple[int, ...]
    written_registers: frozenset[int]
    written_stack: frozenset[int]


class DependencyUse(NamedTuple):
    position: tuple[int, int]
    registers: tuple[int, ...] = ()
    stack_load: int | None = None


class CalleeExit(Enum):
    RETURN = "return"
    NON_RETURNING = "non_returning"
    INTERNAL = "internal"
    REJECT = "reject"


def false_dependency_profile_eligible(count: int, child_entry_counts: Iterable[int],
                                      options: FalseDependencyOptions = DEFAULT_OPTIONS) -> bool:
    """Compare a loop's backedge count and the header-block counts of its direct child loops."""
    return count >= options.min_execution_count and all(value == 0 for value in child_entry_counts)


def false_dependency_region_blocks(
    blocks: Iterable[int], entry_predecessors: Iterable[int], loop_members: Set[int],
) -> tuple[frozenset[int], frozenset[int]]:
    return frozenset(blocks), frozenset(predecessor for predecessor in entry_predecessors if predecessor in loop_members)


def false_dependency_callee_blocks(
    blocks: Iterable[int], blocks_postdominated_by_exits: Iterable[Set[int]], call_blocks: Set[int],
) -> tuple[bool, frozenset[int]]:
    excluded = set().union(*blocks_postdominated_by_exits)
    retained = frozenset(blocks).difference(excluded)
    return retained.isdisjoint(call_blocks), retained


def false_dependency_postdominators(
    blocks: Sequence[Sequence[int]], successors: Sequence[Sequence[int]], active: Set[int], cfi: Set[int],
) -> tuple[tuple[int, ...], dict[int, int]]:
    universe = (1 << sum(map(len, blocks))) - 1
    boundaries = [universe if edges else 0 for edges in successors]
    before = dict.fromkeys(chain.from_iterable(blocks), universe)
    while True:
        previous = tuple(before[block[0]] if block else boundaries[i] for i, block in enumerate(blocks))
        for i, (block, edges) in enumerate(zip(blocks, successors, strict=True)):
            mask = universe if edges else 0
            for target in edges:
                if target in active:
                    mask &= previous[target]
            boundaries[i] = mask
            for ordinal in reversed(block):
                if ordinal not in cfi:
                    mask |= 1 << ordinal
                before[ordinal] = mask
        if previous == tuple(before[block[0]] if block else boundaries[i] for i, block in enumerate(blocks)):
            return tuple(boundaries), before


def false_dependency_call_form(row: Instruction, block_count: int) -> tuple[bool, bool]:
    """Return whether the form is eligible and whether it needs symbol resolution."""
    if not block_count:
        return True, False
    count = prime_operand_count(row.operands)
    direct = count == 1 and row.operands[0][0] == SYMBOL
    return direct, direct


def false_dependency_callee_entry(ordinal: int | None, already_known: bool, has_auxiliary_range: bool) -> bool:
    return ordinal == 0 and not already_known and not has_auxiliary_range


def false_dependency_callee_exit(successors: int, *, has_instruction: bool, returns: bool, tail_call: bool,
                                 indirect_branch: bool, jump_table_address: int) -> CalleeExit:
    if not has_instruction:
        return CalleeExit.REJECT
    if returns:
        return CalleeExit.RETURN
    if tail_call or (indirect_branch and not jump_table_address):
        return CalleeExit.REJECT
    return CalleeExit.INTERNAL if successors else CalleeExit.NON_RETURNING


def false_dependency_instruction_ordinals(anchor: int, region: Iterable[Iterable[int]],
                                          callees: Iterable[Iterable[Iterable[int]]]) -> dict[int, int]:
    indices = {anchor: 1}
    blocks = chain(region, chain.from_iterable(callees))
    for ordinal, instruction in enumerate(chain.from_iterable(blocks), start=2):
        indices.setdefault(instruction, ordinal & MASK32)
    return indices


def is_zeroing_gpr_xor(row: Instruction) -> bool:
    return row.opcode in ZEROING_XOR_OPCODES and row.operands[0][1] == row.operands[2][1]


def false_dependency_register_reads(row: Instruction, register_aliases: Mapping[int, Set[int]], *,
                                    explicit_definitions: int, implicit_reads: Iterable[int],
                                    repeat_register: int, prefix_or_cfi: bool) -> frozenset[int]:
    if prefix_or_cfi:
        return frozenset()
    reads = set(implicit_reads)
    if row.flags == REPEAT_PREFIX:
        reads.add(repeat_register)
    if not is_zeroing_gpr_xor(row):
        operands = row.operands[explicit_definitions:prime_operand_count(row.operands)]
        reads.update(value for kind, value in operands if kind == REGISTER)
    return frozenset(alias for register in reads for alias in register_aliases[register])


def false_dependency_stack_join(offsets: Iterable[int], *, entry: bool) -> int:
    known = set(offsets) - {STACK_UNREACHABLE}
    if entry:
        known.add(0)
    if len(known) > 1:
        return STACK_CONFLICT
    return next(iter(known), STACK_UNREACHABLE)


def false_dependency_stack_adjustment(row: Instruction, rsp: int, *, admitted_callee: bool | None = None,
                                      returns: bool = False, writes_rsp: bool = False) -> int | None:
    stack_delta = STACK_OPCODE_ADJUSTMENTS.get(row.opcode)
    if stack_delta is not None:
        return stack_delta
    if admitted_callee is not None:
        return -8 if admitted_callee else 0
    if returns:
        return 8
    if not writes_rsp:
        return 0
    operands = row.operands
    if row.opcode in ("ADD64ri8", "ADD64ri32", "SUB64ri8", "SUB64ri32"):
        if operands[1] == (REGISTER, rsp) and operands[2][0] == IMMEDIATE:
            return -operands[2][1] if row.opcode.startswith("SUB") else operands[2][1]
    if row.opcode == "LEA64r" and operands[1] == (REGISTER, rsp):
        if operands[3] == (REGISTER, 0) and operands[4][0] == IMMEDIATE and operands[5] == (REGISTER, 0):
            return operands[4][1]
    return None


def false_dependency_stack_offset(offset: int, adjustment: int | None) -> int:
    if offset in (STACK_UNREACHABLE, STACK_CONFLICT):
        return offset
    if adjustment is None:
        return STACK_CONFLICT
    return _signed32(offset + adjustment)


def _signed32(value: int) -> int:
    return ((value - STACK_UNREACHABLE) & MASK32) + STACK_UNREACHABLE


def solve_false_dependency_stack_flow(points: Mapping[int, StackFlowPoint], entry: int,
                                      max_iterations: int) -> tuple[bool, int, dict[int, tuple[int, int]]]:
    offsets = dict.fromkeys(points, (STACK_UNREACHABLE, STACK_UNREACHABLE))
    pending = deque([entry])
    iterations = 0
    while pending and iterations < max_iterations:
        index = pending.popleft()
        point = points[index]
        incoming = false_dependency_stack_join((offsets[source][1] for source in point.sources), entry=index == entry)
        outgoing = false_dependency_stack_offset(incoming, point.adjustment)
        iterations += 1
        if offsets[index] != (incoming, outgoing):
            offsets[index] = incoming, outgoing
            pending.extend(point.successors)
    return not pending, iterations, offsets


def false_dependency_stack_reference(row: Instruction, incoming: int, rsp: int,
                                     memory_operand: int | None) -> tuple[bool, StackReference | None]:
    if incoming in (STACK_UNREACHABLE, STACK_CONFLICT):
        return False, None
    operands = row.operands
    width = STACK_OPCODE_ADJUSTMENTS.get(row.opcode)
    if width is not None:
        kind, value = operands[0] if operands else (0, 0)
        if width < 0 and kind in (REGISTER, IMMEDIATE):
            offset = false_dependency_stack_offset(incoming, width)
            return True, StackReference(offset, -width, True, False, value if kind == REGISTER else 0)
        if width > 0 and kind == REGISTER:
            return True, StackReference(incoming, width, False, False, value)
        return False, None
    if memory_operand is None or operands[memory_operand] != (REGISTER, rsp):
        return True, None
    displacement_kind, displacement = operands[memory_operand + 3]
    offset = false_dependency_stack_offset(incoming, displacement if displacement_kind == IMMEDIATE else 0)
    if row.opcode in STACK_LOAD_WIDTHS:
        return True, StackReference(offset, STACK_LOAD_WIDTHS[row.opcode], False, False, operands[0][1])
    if row.opcode in STACK_STORE_WIDTHS:
        kind, value = operands[memory_operand + 5]
        return True, StackReference(offset, STACK_STORE_WIDTHS[row.opcode], True, kind == IMMEDIATE,
                                    _signed32(value) if kind == IMMEDIATE else value)
    return False, None


def false_dependency_resources(register_names: Sequence[str], aliases: Mapping[int, Set[int]],
                               stack_slots: Iterable[tuple[int, int]]) -> tuple[frozenset[int], frozenset[int]]:
    registers = set().union(*(aliases[register_names.index(name)] for name in DEPENDENCY_GPRS))
    registers.update(register_names.index(name) for name in DEPENDENCY_VECTOR_REGISTERS)
    return frozenset(registers), frozenset(offset for offset, _ in stack_slots)


def false_dependency_resource_writes(
    opcode: str, registers: frozenset[int], normalized_writes: Set[int], access: StackReference | None,
    *, admitted_call: bool | None = None,
) -> tuple[frozenset[int], frozenset[int]]:
    if admitted_call is not None:
        return (frozenset() if admitted_call else registers), frozenset()
    if opcode == "VZEROUPPER":
        return frozenset(), frozenset()
    stack_writes = frozenset({access.offset}) if access and access.store else frozenset()
    return registers.intersection(normalized_writes), stack_writes


def merge_false_dependency_predecessors(
    base: DependencyState, predecessors: Sequence[DependencyPredecessor], *, entry: bool,
    initial_block: int, anchor: int,
) -> DependencyState:
    if len(predecessors) == 1 and not entry:
        predecessor = predecessors[0]
        state = predecessor.state
        block = predecessor.block if predecessor.at_block_end else state.block
        return DependencyState(block, dict(state.registers), dict(state.stack))

    block = base.block
    registers, stack = dict(base.registers), dict(base.stack)
    primary = None
    if predecessors:
        primary = max(range(len(predecessors)), key=lambda i: (predecessors[i].count & MASK32, i))
        if predecessors[primary].count & MASK32 == 0:
            primary = None
    for index, predecessor in enumerate(predecessors):
        if index == primary:
            block = predecessor.block
        for target, sources in ((registers, predecessor.state.registers), (stack, predecessor.state.stack)):
            for key, definition in sources.items():
                position, hot, cold = target[key]
                writer = frozenset({definition.position}) if definition.position[1] else frozenset()
                if predecessor.count == 0:
                    cold |= definition.hot | definition.cold | writer
                else:
                    cold |= definition.cold
                    hot |= definition.hot
                    if index == primary and writer:
                        position = definition.position
                    elif index != primary:
                        hot |= writer
                target[key] = DependencyDefinition(position, hot, cold)

    if entry:
        block = block or initial_block
        for target in (registers, stack):
            for key, definition in target.items():
                if definition.position[1]:
                    target[key] = definition._replace(hot=definition.hot | {(0, anchor)})
                else:
                    target[key] = definition._replace(position=(definition.position[0], anchor))
    return DependencyState(block, registers, stack)


def false_dependency_states_equal(left: DependencyState, right: DependencyState) -> bool:
    return left.registers == right.registers and left.stack == right.stack


def solve_false_dependency_dataflow(
    base: DependencyState, points: Mapping[int, DependencyFlowPoint], entry: int, *,
    initial_block: int, anchor: int, max_iterations: int,
) -> tuple[bool, int, dict[int, tuple[DependencyState, DependencyState]]]:
    states = dict.fromkeys(points, (base, base))
    pending = deque([entry])
    iterations = 0
    while pending and iterations < max_iterations:
        instruction = pending.popleft()
        point = points[instruction]
        predecessors = tuple(DependencyPredecessor(points[src].count, points[src].block,
                                                   points[src].at_block_end, states[src][1])
                             for src in point.predecessors)
        incoming = merge_false_dependency_predecessors(base, predecessors, entry=instruction == entry,
                                                       initial_block=initial_block, anchor=anchor)
        definition = DependencyDefinition((point.block, instruction))
        written_registers = incoming.registers.keys() & point.written_registers
        written_stack = incoming.stack.keys() & point.written_stack
        outgoing = DependencyState(incoming.block,
                                   {**incoming.registers, **dict.fromkeys(written_registers, definition)},
                                   {**incoming.stack, **dict.fromkeys(written_stack, definition)})
        iterations += 1
        old_incoming, old_outgoing = states[instruction]
        if not (false_dependency_states_equal(old_incoming, incoming) and false_dependency_states_equal(old_outgoing, outgoing)):
            states[instruction] = incoming, outgoing
            pending.extend(point.successors)
    return not pending, iterations, states


def false_dependency_chain_use(
    writer: tuple[int, int], reader: tuple[int, int], marker: int,
    exit_markers: Mapping[int, int], entry_block: int, initial_block: int, anchor: int,
    iterations: int, limit: int,
) -> tuple[bool, int, bool]:
    if iterations >= limit:
        return False, iterations, False
    iterations += 1
    if writer[1] in (0, anchor) or (writer[0] == reader[0] and writer[1] < reader[1]):
        return True, iterations, False
    if reader[0] == entry_block:
        return True, iterations, True
    while iterations < limit:
        iterations += 1
        if marker in (0, initial_block, writer[0]) or marker not in exit_markers:
            return True, iterations, False
        if marker == entry_block:
            return True, iterations, True
        marker = exit_markers[marker]
    return False, iterations, False


def collect_false_dependency_uses(
    uses: Iterable[DependencyUse], incoming: Mapping[int, DependencyState], block_counts: Mapping[int, int],
    exit_markers: Mapping[int, int], eligible_markers: Set[int], *, entry_block: int,
    initial_block: int, anchor: int, max_iterations: int,
) -> tuple[bool, int, dict[tuple[int, int], set[tuple[int, int]]]]:
    chains: dict[tuple[int, int], set[tuple[int, int]]] = {}
    if entry_block not in exit_markers or exit_markers[entry_block] not in eligible_markers:
        return False, 0, chains
    iterations = 0
    for use in uses:
        block, instruction = use.position
        if not block_counts[block] or instruction not in incoming:
            continue
        state = incoming[instruction]
        for resource, definition in _false_dependency_read_definitions(use, state):
            complete, iterations, recorded = false_dependency_chain_use(
                definition.position, use.position, state.block, exit_markers, entry_block,
                initial_block, anchor, iterations, max_iterations,
            )
            if not complete:
                return False, iterations, chains
            if recorded:
                chains.setdefault(resource, set()).add(use.position)
    return True, iterations, chains


def _false_dependency_read_definitions(use: DependencyUse, state: DependencyState):
    for register in use.registers:
        if register in state.registers:
            yield (0, register), state.registers[register]
    offset = use.stack_load
    if offset is not None and offset in state.stack:
        yield (1, offset), state.stack[offset]


def _uncut_false_dependency_writers(position, uses, incoming, cuts):
    instruction = position[1]
    if instruction in incoming:
        for resource, definition in _false_dependency_read_definitions(uses[instruction], incoming[instruction]):
            if (position, resource) not in cuts:
                yield definition.position


def score_false_dependency_chain(
    root: tuple[int, int], uses: Mapping[int, DependencyUse], incoming: Mapping[int, DependencyState],
    members: Set[tuple[int, int]], cuts: Set[tuple[tuple[int, int], tuple[int, int]]], *,
    anchor: int, max_iterations: int, iterations: int = 0, include_root: bool = False,
) -> tuple[bool, int, tuple[tuple[int, int], ...]]:
    best = ()
    if root[1] in (0, anchor):
        return True, iterations, best
    if iterations >= max_iterations:
        return False, iterations, best
    iterations += 1
    frames = [_uncut_false_dependency_writers(root, uses, incoming, cuts)]
    path = [root] if include_root else []
    active = set(path)
    while frames:
        writer = next(frames[-1], None)
        if writer is None:
            frames.pop()
            if path:
                active.remove(path.pop())
        elif writer == root:
            if len(path) > len(best):
                best = tuple(path)
        elif writer not in active and writer in members and writer[1] not in (0, anchor):
            if iterations >= max_iterations:
                return False, iterations, best
            iterations += 1
            path.append(writer)
            active.add(writer)
            frames.append(_uncut_false_dependency_writers(writer, uses, incoming, cuts))
    return True, iterations, best


def false_dependency_components(
    roots: Iterable[tuple[int, int]], uses: Mapping[int, DependencyUse], incoming: Mapping[int, DependencyState],
    cuts: Set[tuple[tuple[int, int], tuple[int, int]]], *, anchor: int,
) -> tuple[dict[tuple[int, int], set[tuple[int, int]]], tuple[frozenset[tuple[int, int]], ...]]:
    def predecessors(position):
        return (writer for writer in _uncut_false_dependency_writers(position, uses, incoming, cuts)
                if writer[1] not in (0, anchor))

    reverse: dict[tuple[int, int], set[tuple[int, int]]] = {}
    finished = []
    visited = set()
    for root in roots:
        for writer in predecessors(root):
            reverse.setdefault(writer, set()).add(root)
        if root in visited:
            continue
        visited.add(root)
        frames = [(root, predecessors(root))]
        while frames:
            position, edges = frames[-1]
            writer = next(edges, None)
            if writer is None:
                finished.append(position)
                frames.pop()
            elif writer not in visited:
                visited.add(writer)
                frames.append((writer, predecessors(writer)))

    visited.clear()
    components = []
    for root in reversed(finished):
        if root in visited:
            continue
        component = {root}
        visited.add(root)
        pending = [root]
        while pending:
            for reader in reverse.setdefault(pending.pop(), set()):
                if reader not in visited:
                    visited.add(reader)
                    component.add(reader)
                    pending.append(reader)
        if len(component) > 1:
            components.append(frozenset(component))
    return reverse, tuple(components)


def score_false_dependency_region(
    entry: int, resources: Iterable[tuple[int, int]], roots: Iterable[tuple[int, int]],
    uses: Mapping[int, DependencyUse], incoming: Mapping[int, DependencyState],
    cuts: Set[tuple[tuple[int, int], tuple[int, int]]], *, anchor: int, max_iterations: int, iterations: int = 0,
) -> tuple[bool, int, tuple[tuple[int, int], ...]]:
    _, components = false_dependency_components(roots, uses, incoming, cuts, anchor=anchor)
    state = incoming[entry]
    best = ()
    for kind, resource in resources:
        root = (state.stack if kind else state.registers)[resource].position
        for component in components:
            if root in component:
                complete, iterations, path = score_false_dependency_chain(root, uses, incoming, component, cuts,
                                                                           anchor=anchor, max_iterations=max_iterations,
                                                                           iterations=iterations, include_root=True)
                if len(path) > len(best):
                    best = path
                if not complete:
                    return False, iterations, best
    return True, iterations, best


def scalar_merge_source(opcode: str) -> LaneRange | None:
    width = SCALAR_MERGE_WIDTHS.get(opcode)
    return LaneRange(1, width, 128) if width else None


def replace_scalar_merge_source(row: Instruction, lanes: LaneRange, xmm15: int) -> Instruction | None:
    if scalar_merge_source(row.opcode) != lanes:
        return None
    kind, _ = row.operands[1]
    return row._replace(operands=(row.operands[0], (kind, xmm15), *row.operands[2:]))


def restore_vector_lanes(source: int, destination: int, begin: int, end: int,
                         legacy_xmm: frozenset[int]) -> Instruction | None:
    if source not in legacy_xmm or destination not in legacy_xmm or begin not in (32, 64) or end != 128:
        return None
    return Instruction("VMOVSSrr" if begin == 32 else "VMOVSDrr", 0, 0,
                       ((1, destination), (1, source), (1, destination)))


def scalar_lane_definitions(opcode: str) -> tuple[LaneDefinition, ...] | None:
    width = SCALAR_MERGE_WIDTHS.get(opcode)
    if width:
        inputs = (LaneRange(-1 if "rm" in opcode else 2, 0, 32),)
    elif opcode in ("VMULSSrr", "VMULSSrr_Int"):
        width, inputs = 32, (LaneRange(1, 0, 32), LaneRange(2, 0, 32))
    elif opcode in ("VCVTTSS2SIrr", "VCVTTSS2SIrr_Int"):
        return (LaneDefinition(LaneRange(0, 0, 32), (LaneRange(1, 0, 32),), False),)
    else:
        return None
    return (LaneDefinition(LaneRange(0, 0, width), inputs, False),
            LaneDefinition(LaneRange(0, width, 128), (LaneRange(1, width, 128),), True))


def can_delay_scalar_restore(row: Instruction, lanes: LaneRange, source: int, destination: int,
                             superregisters: Sequence[int]) -> bool:
    definitions = scalar_lane_definitions(row.opcode)
    if definitions is None:
        return False
    source_parent, destination_parent = superregisters[source], superregisters[destination]

    def overlaps(span: LaneRange, parent: int) -> bool:
        return (span.operand >= 0 and span.begin < lanes.end and span.end > lanes.begin
                and superregisters[row.operands[span.operand][1]] == parent)

    for target, inputs, copy in definitions:
        same_lane_copy = copy and target[1:] == lanes[1:] and overlaps(target, destination_parent)
        if not same_lane_copy and any(overlaps(span, destination_parent) for span in inputs):
            return False
        if overlaps(target, source_parent):
            return False
    return True


def false_dependency_score_eligible(baseline: int, candidate_score: int,
                                    options: FalseDependencyOptions = DEFAULT_OPTIONS) -> bool:
    """Compare the simulated score with the original count scaled by the allowed percentage."""
    bound = (baseline * (100 - options.min_chain_reduction)) & MASK32
    return candidate_score <= bound


def false_dependency_iteration_allowed(iterations: int, options: FalseDependencyOptions = DEFAULT_OPTIONS) -> bool:
    return iterations < options.max_iterations
