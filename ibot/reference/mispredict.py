"""Admission rules for Intel's profile-guided conditional branch conversion."""

from collections.abc import Callable, Collection, Iterator, Mapping
from dataclasses import dataclass
from typing import NamedTuple

from .control_flow import UNKNOWN_COUNT
from .x86_shortening import ANNOTATION_MARKER, IMMEDIATE, Instruction


@dataclass(frozen=True)
class MispredictOptions:
    min_execution_count: int = 1_000
    min_known_rate_percent: int = 5
    min_mispredict_count: int = 10_000
    max_region_instructions: int = 10
    max_region_blocks: int = 2
    max_stack_instructions: int = 5
    function_limit: int = 0
    region_start: int = 0
    dry_run: bool = False


DEFAULT_OPTIONS = MispredictOptions()
MASK32 = (1 << 32) - 1
CONVERSION_STAGES = (
    "LegalityCheck", "LinearizeRegion", "ConvertSimpleMOV", "SanitizeLoadStore", "RestoreRegisters",
    "AddComputeEFLAGS", "SpillAndRestoreEFLAGS", "OffsetStackRef", "MoveStackPointer",
)
SIMPLE_REGISTER_MOVES = frozenset(("MOV8rr", "MOV16rr", "MOV32rr", "MOV64rr"))
CONDITIONAL_MOVE_OPCODES = {f"MOV{width}{form}": f"CMOV{width}{form}" for width in (16, 32, 64) for form in ("rm", "rr")}
TEMPORARY_GPR_CANDIDATES = frozenset((51, 52, 53, 54, 55, 56, 60, *range(119, 127)))


class RegionDecision(NamedTuple):
    next_region: int
    mark_function: bool
    rewrite: bool


class RegionRewrite(NamedTuple):
    instructions: tuple[Instruction, ...]
    count: int
    misses: int


class RegionEntry(NamedTuple):
    admitted: bool
    assessed: bool
    block_checks: tuple[int, ...]
    path_checks: tuple[int, ...]
    direct_edges: tuple[bool, ...]


class RegionPaths(NamedTuple):
    outcomes: tuple[bool, ...]
    visits: tuple[int, ...]
    checks: tuple[int, ...]
    members: frozenset[int]
    active: tuple[int, ...]
    links: tuple[tuple[int, int, int], ...]


class NestedRegions(NamedTuple):
    admitted: bool
    entries: tuple[int, ...]
    visits: tuple[tuple[int, int], ...]
    decisions: tuple[tuple[int, bool], ...]
    members: tuple[tuple[int, tuple[int, ...]], ...]
    conditions: tuple[tuple[int, int], ...]
    links: tuple[tuple[int, int, int], ...]


class BranchPredicate(NamedTuple):
    operator: str
    source: int | None = None
    terms: tuple["BranchPredicate", ...] = ()


class RegisterMove(NamedTuple):
    source: int
    destination: int


class MemoryAddress(NamedTuple):
    base: int
    scale: int
    index: int
    displacement: int
    segment: int
    expression: int


class AddressComputation(NamedTuple):
    register: int
    address: MemoryAddress


class ScratchSpill(NamedTuple):
    register: int
    restore: bool
    slot: str


class SpillRecord(NamedTuple):
    spill: ScratchSpill
    flags: int


class FlagsComputation(NamedTuple):
    first: int
    second: int
    slot: str


class FlagCapture(NamedTuple):
    slot: str
    source_block: int


class FlagReload(NamedTuple):
    scratch: int
    slot: str


def function_is_eligible(translatable: bool, state: int, excluded: bool, converted_functions: int,
                         options: MispredictOptions = DEFAULT_OPTIONS) -> bool:
    return bool(translatable and state == 2 and not excluded
                and (options.function_limit == 0 or converted_functions < options.function_limit))


def branch_is_eligible(successors: int, conditional: bool, execution_count: int, first_edge_count: int,
                       second_edge_count: int, mispredicts: int,
                       options: MispredictOptions = DEFAULT_OPTIONS) -> bool:
    if successors != 2 or not conditional or execution_count < options.min_execution_count:
        return False
    if mispredicts == UNKNOWN_COUNT or mispredicts < options.min_mispredict_count:
        return False
    total = (first_edge_count + second_edge_count) & MASK32
    # With zero total the native division produces infinity or NaN.
    return total == 0 or float(mispredicts) / float(total) >= options.min_known_rate_percent / 100.0


def region_fits(instructions: int, blocks: int, options: MispredictOptions = DEFAULT_OPTIONS) -> bool:
    return instructions <= options.max_region_instructions and blocks <= options.max_region_blocks


def assess_region_entry(conditional: bool, successors: tuple[int, ...], exit_block: int | None,
                        cached: bool | None, seen: bool, unsuitable_blocks: frozenset[int],
                        failed_paths: frozenset[int]) -> RegionEntry:
    if cached is False or not conditional or len(successors) != 2 or exit_block is None:
        return RegionEntry(False, False, (), (), ())
    if cached is True:
        return RegionEntry(True, False, (), (), ())
    if seen:
        return RegionEntry(False, False, (), (), ())
    block_checks = []
    for successor in reversed(successors):
        if successor == exit_block:
            continue
        block_checks.append(successor)
        if successor in unsuitable_blocks:
            return RegionEntry(False, True, tuple(block_checks), (), ())
    path_checks = []
    for successor in block_checks:
        path_checks.append(successor)
        if successor in failed_paths:
            return RegionEntry(False, True, tuple(block_checks), tuple(path_checks), ())
    return RegionEntry(True, True, tuple(block_checks), tuple(path_checks),
                       tuple(successor == exit_block for successor in successors))


def follow_linear_region_arms(head: int, successors: tuple[int, int], exit_block: int,
                              following: Mapping[int, int | None], unsuitable: frozenset[int],
                              initial_members: frozenset[int], initial_active: tuple[int, ...]) -> RegionPaths:
    """Follow single-successor blocks in the conditional region's native arm order."""
    members = set(initial_members)
    active = list(initial_active)
    checks, outcomes, visits = [], [], []
    links = {}

    def attach(parent, current):
        if parent == head:
            for index, successor in enumerate(successors):
                if successor == current:
                    links.setdefault((parent, index), current)
        else:
            links.setdefault((parent, 1), current)

    def visit(parent, current):
        visits.append(current)
        if current == head or current in active:
            return False
        if current in members or current == exit_block:
            attach(parent, current)
            return True
        checks.append(current)
        if current in unsuitable:
            return False
        members.add(current)
        active.append(current)
        successor = following[current]
        if successor is None:
            return False
        attach(parent, current)
        if not visit(current, successor):
            return False
        active.pop()
        return True

    for start in reversed(successors):
        accepted = visit(head, start)
        outcomes.append(accepted)
        if not accepted:
            break
    return RegionPaths(tuple(outcomes), tuple(visits), tuple(checks), frozenset(members), tuple(active),
                       tuple((parent, slot, target) for (parent, slot), target in sorted(links.items())))


class NestedRegionWalk:
    """Walk candidates in one function, reusing earlier head decisions and members."""

    def __init__(self, graph, postdominators, branch_conditions, unsuitable, *, observe=None):
        self.graph, self.postdominators, self.branch_conditions = graph, postdominators, branch_conditions
        self.blocked = unsuitable if callable(unsuitable) else unsuitable.__contains__
        self.observe = observe
        self.decisions, self.members, self.conditions, self.links = {}, {}, {}, {}

    def walk(self, head):
        graph, postdominators, branch_conditions = self.graph, self.postdominators, self.branch_conditions
        decisions, members, conditions, links = self.decisions, self.members, self.conditions, self.links
        entries, visits, seen = [], [], set()

        def note(kind, label, result=None):
            if self.observe is not None:
                self.observe(kind, label, result)

        def attach(parent, target):
            if parent is None:
                return
            if parent in branch_conditions:
                for slot, successor in enumerate(graph[parent]):
                    if successor == target:
                        links.setdefault((parent, slot), target)
            else:
                links.setdefault((parent, 1), target)

        def decline_path(owner):
            note('path_declined', owner)
            return False

        def follow(owner, current, parent, active):
            visits.append((owner, current))
            if current == owner or current in active:
                return decline_path(owner)
            region = members[owner]
            if current == postdominators[owner] or current in region:
                attach(parent, current)
                return True
            if self.blocked(current):
                return decline_path(owner)
            region.add(current)
            active.add(current)
            successors = graph[current]
            if len(successors) == 1:
                attach(parent, current)
                success = yield follow(owner, successors[0], current, active)
            elif (yield build(current)):
                nested = members[current]
                region.update(nested)
                added = nested - active
                active.update(added)
                attach(parent, current)
                success = yield follow(owner, postdominators[current], None, active)
                if success:
                    active.difference_update(added)
            else:
                return decline_path(owner)
            if not success:
                return decline_path(owner)
            active.remove(current)
            return True

        def finish(entry, admitted):
            decisions[entry] = admitted
            note('entry_return', entry, admitted)
            return admitted

        def build(entry):
            entries.append(entry)
            note('entry', entry)
            cached = decisions.get(entry)
            if cached is not None:
                note('cached_head', entry, cached)
            if cached is False or len(graph[entry]) != 2 or entry not in branch_conditions:
                return finish(entry, False)
            exit_block = postdominators.get(entry)
            note('join', entry, exit_block)
            if exit_block is None:
                return finish(entry, False)
            if cached is True:
                return finish(entry, True)
            if entry in seen:
                note('seen', entry)
                return finish(entry, False)
            seen.add(entry)
            members[entry] = set()
            paths = tuple(block for block in reversed(graph[entry]) if block != exit_block)
            if any(self.blocked(block) for block in paths):
                return finish(entry, False)
            active = set()
            for block in paths:
                if not (yield follow(entry, block, entry, active)):
                    return finish(entry, False)
            attach(entry, exit_block)
            conditions[entry] = branch_conditions[entry]
            return finish(entry, True)

        # A measured function can contain more consecutive blocks than Python's recursion limit.
        pending, admitted = [build(head)], None
        while pending:
            try:
                child = pending[-1].send(admitted)
            except StopIteration as done:
                pending.pop()
                admitted = done.value
            else:
                pending.append(child)
                admitted = None
        return admitted, tuple(entries), tuple(visits)


def build_nested_regions(head: int, graph: Mapping[int, tuple[int, ...]], postdominators: Mapping[int, int],
                         branch_conditions: Mapping[int, int], unsuitable: frozenset[int] | Callable[[int], bool]) -> NestedRegions:
    walk = NestedRegionWalk(graph, postdominators, branch_conditions, unsuitable)
    admitted, entries, visits = walk.walk(head)
    return NestedRegions(admitted, entries, visits, tuple(sorted(walk.decisions.items())),
                         tuple((entry, tuple(sorted(nodes))) for entry, nodes in sorted(walk.members.items())),
                         tuple(sorted(walk.conditions.items())),
                         tuple((parent, slot, target) for (parent, slot), target in sorted(walk.links.items())))


def stack_fits(stack_instructions: int, options: MispredictOptions = DEFAULT_OPTIONS) -> bool:
    return stack_instructions <= options.max_stack_instructions


def instruction_prefix(instructions: tuple[Instruction, ...], branch_opcodes: Collection[str]) -> tuple[Instruction, ...]:
    limit = next((i for i, row in enumerate(instructions) if row.opcode in branch_opcodes), len(instructions))
    return instructions[:limit]


def conversion_stage_order(results: tuple[bool, ...], previously_ready: bool = False) -> tuple[tuple[str, ...], bool]:
    if len(results) != len(CONVERSION_STAGES):
        raise ValueError("Expected one result for each conversion stage")
    failure = next((i for i, result in enumerate(results) if not result), None)
    if failure is None:
        return CONVERSION_STAGES, True
    return CONVERSION_STAGES[:failure + 1], previously_ready


def walk_region_successors(head: int, exit_block: int, successors: Mapping[int, tuple[int, ...]]) -> Iterator[int]:
    """Reproduce the native worklist, including a second visit to a node already queued."""
    pending, visited = [head], set()
    while pending:
        current = pending.pop()
        visited.add(current)
        yield current
        if current != exit_block:
            pending.extend(target for target in reversed(successors.get(current, ())) if target not in visited)


def walk_region(head: int, exit_block: int, links: tuple[tuple[int, int, int], ...]) -> Iterator[int]:
    """Visit a region in first-arm-first depth order without following its exit."""
    arms = {}
    for parent, slot, target in links:
        arms.setdefault(parent, {})[slot] = target
    successors = {p: tuple(edges[slot] for slot in (0, 1) if slot in edges) for p, edges in arms.items()}
    yield from walk_region_successors(head, exit_block, successors)


def region_flags_are_legal(head: int, exit_block: int, links: tuple[tuple[int, int, int], ...],
                           live_registers: Mapping[int, frozenset[int]], flags_aliases: frozenset[int],
                           *, include_endpoints: bool = False) -> tuple[bool, tuple[int, ...]]:
    """Check live-in flags in first-arm-first depth order."""
    checked = []
    for current in walk_region(head, exit_block, links):
        if include_endpoints or current not in (head, exit_block):
            checked.append(current)
            if flags_aliases & live_registers[current]:
                return False, tuple(checked)
    return True, tuple(checked)


def linear_region_order(head: int, exit_block: int, links: tuple[tuple[int, int, int], ...],
                        members: Collection[int]) -> tuple[int, ...]:
    """Order an accepted acyclic region after visiting each in-region predecessor."""
    successors: dict[int, dict[int, int]] = {}
    predecessors: dict[int, set[int]] = {}
    for parent, slot, target in links:
        successors.setdefault(parent, {})[slot] = target
        if parent in members:
            predecessors.setdefault(target, set()).add(parent)
    pending, visited, order = [head], set(), []
    while pending:
        current = pending.pop()
        visited.add(current)
        if current != head:
            order.append(current)
        for _, target in sorted(successors.get(current, {}).items(), reverse=True):
            if target != exit_block and predecessors.get(target, set()) <= visited:
                pending.append(target)
    return tuple(order)


def conjoin_region_predicates(left: BranchPredicate, right: BranchPredicate) -> BranchPredicate:
    def flatten(predicate):
        if predicate.operator == "and":
            for term in predicate.terms:
                yield from flatten(term)
        else:
            yield predicate

    terms = (*flatten(left), *flatten(right))
    return terms[0] if len(terms) == 1 else BranchPredicate("and", terms=terms)


def linear_region_predicates(
    head: int, order: tuple[int, ...], links: tuple[tuple[int, int, int], ...],
    members: Collection[int], conditional: Collection[int],
) -> tuple[bool, tuple[tuple[int, BranchPredicate], ...]]:
    """Assign each interior node a predicate from its sole in-region predecessor."""
    incoming: dict[int, list[tuple[int, int]]] = {}
    for parent, slot, target in links:
        if parent in members:
            incoming.setdefault(target, []).append((parent, slot))

    always = BranchPredicate("and")
    predicates = {head: always}
    for current in order:
        parents = incoming.get(current, ())
        if len(parents) != 1:
            return False, tuple(predicates.items())
        (parent, slot), = parents
        previous = predicates[parent]
        if parent in conditional:
            edge = BranchPredicate("jcc", parent)
            if slot == 1:
                edge = BranchPredicate("not", terms=(edge,))
            inherited = always if previous == always else BranchPredicate("predicate", parent)
            predicates[current] = conjoin_region_predicates(inherited, edge)
        else:
            predicates[current] = previous
    return True, tuple(predicates.items())


def simple_register_move(row: Instruction) -> RegisterMove | None:
    if row.opcode in SIMPLE_REGISTER_MOVES:
        return RegisterMove(row.operands[1][1] & 0xFFFF, row.operands[0][1] & 0xFFFF)
    if row.opcode in ("LEAVE", "LEAVE64"):
        return RegisterMove(0x34, 0x3D)  # RBP to RSP in Intel's register table.
    return None


def sanitize_memory_address(row: Instruction, start: int, register: int) -> tuple[AddressComputation, Instruction]:
    """Build the default address-computation and memory-instruction records."""
    operand_slice = row.operands[start:start + 5]
    base, scale, index, displacement, segment = (value for _, value in operand_slice)
    symbolic = operand_slice[3][0] == 5
    address = MemoryAddress(base, scale, index, 0 if symbolic else displacement, segment,
                            displacement if symbolic else 0)
    replacement = tuple((kind, value) for (kind, _), value in zip(operand_slice, (register, 1, 0, 0, 0), strict=True))
    return AddressComputation(register, address), row._replace(
        operands=(*row.operands[:start], *replacement, *row.operands[start + 5:]),
    )


def select_region_scratch_register(
    position_live: frozenset[int], region_live: frozenset[int], spill_candidates: frozenset[int],
    exclusions: frozenset[int], spill_exclusions: frozenset[int], frame_aliases: frozenset[int],
    *, use_liveness: bool = True,
) -> tuple[int | None, bool]:
    """Return the selected register and whether it needs a spill slot."""
    if use_liveness:
        unavailable = position_live | frame_aliases | exclusions | (region_live & spill_candidates)
        unused = TEMPORARY_GPR_CANDIDATES - unavailable
        if unused:
            return min(unused), False
    available = spill_candidates - spill_exclusions - exclusions
    return (min(available), True) if available else (None, False)


def scratch_spill_records(register: int, register_name: str) -> tuple[ScratchSpill, ScratchSpill]:
    slot = "scav." + register_name
    return ScratchSpill(register, False, slot), ScratchSpill(register, True, slot)


def choose_flags_scratch_registers(
    position_live: frozenset[int], region_live: frozenset[int], spill_candidates: frozenset[int],
    spill_exclusions: frozenset[int], frame_aliases: frozenset[int], *, use_liveness: bool = True,
) -> tuple[tuple[int | None, bool], tuple[int | None, bool]]:
    first = select_region_scratch_register(position_live, region_live, spill_candidates, frozenset(),
                                           spill_exclusions, frame_aliases, use_liveness=use_liveness)
    excluded = frozenset((0 if first[0] is None else first[0],))
    second = select_region_scratch_register(position_live, region_live, spill_candidates, excluded,
                                            spill_exclusions, frame_aliases, use_liveness=use_liveness)
    return first, second


def flag_record_placement(effects: tuple[str, ...], conditional: bool) -> tuple[int | None, tuple[int, ...]] | None:
    """Plan capture after the last definition and reload before predicated operations."""
    last_definition = None
    reloads = []
    dirty = False
    for index, effect in enumerate(effects):
        if effect == "define":
            last_definition = index
            dirty = True
        elif effect == "predicate" and dirty:
            reloads.append(index)
            dirty = False
    if conditional and last_definition is None:
        return None
    return (last_definition if conditional else None), tuple(reloads)


def conversion_frame_size(spill_slots: int, flag_slots: int, top_slot: bool) -> int:
    return (8 * (spill_slots + (flag_slots + 7) // 8 + int(top_slot))) & MASK32


def offset_stack_reference(row: Instruction, memory_start: int | None, stack_pointer: int,
                           frame_size: int) -> Instruction | None:
    """Copy a stack-based memory operand with its displacement rebased."""
    if memory_start is None or row.operands[memory_start][1] != stack_pointer:
        return None
    displacement = memory_start + 3
    kind, value = row.operands[displacement]
    if kind == 5:
        return row
    signed = (value + frame_size + (1 << 63)) % (1 << 64) - (1 << 63)
    return row._replace(operands=(*row.operands[:displacement], (kind, signed), *row.operands[displacement + 1:]))


def conversion_stack_moves(frame_size: int, stack_pointer: int) -> tuple[Instruction, ...]:
    if not frame_size:
        return ()
    return tuple(Instruction("LEA64r", 0, 0, ((1, stack_pointer), (1, stack_pointer), (2, 1), (1, 0),
                                               (2, (offset + (1 << 31)) % (1 << 32) - (1 << 31)), (1, 0)))
                 for offset in (-frame_size, frame_size))


def number_conversion_slots(spill_slots: int, flag_slots: int, top_slot: bool) -> tuple[tuple[int, ...], tuple[int, ...]]:
    register_slots = spill_slots + int(top_slot)
    flag_base = 8 * register_slots
    return tuple(range(register_slots)), tuple(range(flag_base, flag_base + flag_slots))


def lower_unconditional_spill(register: int, restore: bool, slot: int, stack_pointer: int) -> Instruction:
    address = ((1, stack_pointer), (2, 1), (1, 0), (2, 8 * slot), (1, 0))
    operands = ((1, register), *address) if restore else (*address, (1, register))
    return Instruction("MOV64rm" if restore else "MOV64mr", 0, 0, operands)


def conditional_move_instruction(row: Instruction, condition: int) -> Instruction | None:
    opcode = CONDITIONAL_MOVE_OPCODES.get(row.opcode)
    if opcode is None:
        return None
    boundary = len(row.operands)
    for index in range(boundary - 1, -1, -1):
        kind, _ = row.operands[index]
        if kind == ANNOTATION_MARKER:
            boundary = index
            break
        if kind != IMMEDIATE:
            break
    return row._replace(opcode=opcode, operands=(row.operands[0], *row.operands[:boundary],
                                                (IMMEDIATE, condition), *row.operands[boundary:]))


def lower_predicated_register_move(source: int, destination: int, widths: tuple[int, ...], negate: bool) -> Instruction | None:
    width = widths[source]
    if width != widths[destination] or width not in (2, 4, 8):
        return None
    row = Instruction(f"MOV{8 * width}rr", 0, 0, ((1, destination), (1, source)))
    return conditional_move_instruction(row, 4 + int(negate))


def lower_predicated_address(computation: AddressComputation, frame_size: int, stack_pointer: int,
                             widths: tuple[int, ...], mode: int) -> tuple[bool, tuple[Instruction, ...]]:
    if not mode & 0xFF:
        return False, ()
    base, scale, index, displacement, segment, _ = computation.address
    offset = displacement + (frame_size if base == stack_pointer else 0)
    address = ((1, base), (IMMEDIATE, scale), (1, index), (IMMEDIATE, offset), (1, segment))
    lea = Instruction("LEA64r", 0, 0, ((1, computation.register), *address))
    fallback = lower_predicated_register_move(stack_pointer, computation.register, widths, not bool(mode >> 8))
    return (True, (lea, fallback)) if fallback else (False, (lea,))


def flag_slot_address(stack_pointer: int, offset: int) -> tuple[tuple[int, int], ...]:
    return ((1, stack_pointer), (IMMEDIATE, 1), (1, 0), (IMMEDIATE, offset), (1, 0))


def lower_flag_capture(stack_pointer: int, offset: int, condition: int) -> Instruction:
    return Instruction("SETCCm", 0, 0, (*flag_slot_address(stack_pointer, offset), (IMMEDIATE, condition)))


def lower_flag_reload(stack_pointer: int, offset: int) -> Instruction:
    return Instruction("CMP8mi", 0, 0, (*flag_slot_address(stack_pointer, offset), (IMMEDIATE, 1)))


def lower_flag_computation(predicate: BranchPredicate, stack_pointer: int, offset: int,
                           first_byte: int, second_byte: int, conditions: Mapping[int, int],
                           parent_flags: Mapping[int, int]) -> tuple[bool, tuple[Instruction, ...]]:
    if predicate.operator == "not" and predicate.terms[0].operator == "jcc":
        source = flag_slot_address(stack_pointer, conditions[predicate.terms[0].source])
        return True, (Instruction("ADD8mi", 0, 0, (*source, (IMMEDIATE, 0))),
                      lower_flag_capture(stack_pointer, offset, 4))
    if predicate.operator != "and":
        return False, ()
    rows = []

    def invert(register):
        return Instruction("XOR8ri", 0, 0, ((1, register), (1, register), (IMMEDIATE, 1)))

    def load_term(term, register):
        if term.operator in ("jcc", "predicate"):
            slots = conditions if term.operator == "jcc" else parent_flags
            address = flag_slot_address(stack_pointer, slots[term.source])
            rows.append(Instruction("MOV8rm", 0, 0, ((1, register), *address)))
            return True
        if term.operator == "not" and load_term(term.terms[0], register):
            rows.append(invert(register))
            return True
        return False

    for index, term in enumerate(predicate.terms):
        if not load_term(term, second_byte if index else first_byte):
            return False, tuple(rows)
        if index:
            rows.append(Instruction("AND8rr", 0, 0, ((1, first_byte), (1, first_byte), (1, second_byte))))
    rows.extend((invert(first_byte), lower_flag_capture(stack_pointer, offset, 4)))
    return True, tuple(rows)


def widest_register_alias(register: int, aliases: Mapping[int, frozenset[int]], widths: tuple[int, ...]) -> int:
    widest = max(sorted(aliases[register]), key=widths.__getitem__)
    return widest if widths[widest] else register


def region_spill_exclusions(operands: Collection[int], aliases: Mapping[int, frozenset[int]],
                            widths: tuple[int, ...], frame_register: int) -> frozenset[int]:
    touched = set().union(*(aliases[register] for register in operands))
    return frozenset((frame_register, *(widest_register_alias(register, aliases, widths) for register in touched - {0})))


def region_restore_candidates(
    defined: Collection[int], spill_candidates: frozenset[int], aliases: Mapping[int, frozenset[int]],
    widths: tuple[int, ...], successor_liveness: Collection[frozenset[int]] | None,
) -> tuple[tuple[int, int], ...]:
    candidates = set().union(*(aliases[register] for register in spill_candidates))
    dead = TEMPORARY_GPR_CANDIDATES - set().union(*successor_liveness) if successor_liveness is not None else set()
    result = []
    for register in sorted(candidates.intersection(defined)):
        widest = widest_register_alias(register, aliases, widths)
        if widest not in dead:
            result.append((register, widest))
    return tuple(result)


def block_spill_records(slots: tuple[tuple[int, str], ...]) -> tuple[tuple[SpillRecord, ...], tuple[SpillRecord, ...]]:
    saves = tuple(SpillRecord(ScratchSpill(register, False, slot), 0) for register, slot in reversed(slots))
    restores = tuple(SpillRecord(ScratchSpill(register, True, slot), 0x101) for register, slot in slots)
    return saves, restores


def register_slot_order(registers: Collection[int]) -> tuple[int, ...]:
    """Enumerate Intel's block-local restore map in bucket order."""
    # The 15 admissible GPRs fit in the initial 64 buckets without a resize.
    buckets = [None] * 64
    for register in dict.fromkeys(registers):
        if register not in TEMPORARY_GPR_CANDIDATES:
            raise ValueError("Expected a general-purpose restore register")
        index = register * 37 & 63
        step = 1
        while buckets[index] is not None:
            index = (index + step) & 63
            step += 1
        buckets[index] = register
    return tuple(register for register in buckets if register is not None)


def plan_block_restore_slots(candidates: Collection[tuple[int, int]], block_name: str,
                             register_names: tuple[str, ...]) -> dict[int, tuple[int, str]]:
    slots = {}
    for written, widest in candidates:
        if widest not in slots:
            slots[widest] = written, f"{block_name}.{register_names[written]}"
        else:
            previous, name = slots[widest]
            if previous != written:
                slots[widest] = widest, name
    return slots


def region_decision(ready: bool, regions_seen: int,
                    options: MispredictOptions = DEFAULT_OPTIONS) -> RegionDecision:
    if not ready:
        return RegionDecision(regions_seen, False, False)
    selected = regions_seen >= options.region_start
    return RegionDecision((regions_seen + 1) & MASK32, selected, selected and not options.dry_run)


def rewrite_region_head(instructions: tuple[Instruction, ...], lowered: tuple[Instruction, ...],
                        terminal_branch: int | None, count: int) -> RegionRewrite:
    """Install an already lowered region and carry its head count onto the exit edge."""
    if terminal_branch is not None:
        instructions = instructions[:terminal_branch] + instructions[terminal_branch + 1:]
    return RegionRewrite(instructions + lowered, 0 if count == UNKNOWN_COUNT else count, 0)
