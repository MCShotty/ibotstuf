"""Derive physical assignments for an admitted indexed read from its scalar and virtual instruction graphs."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .decoded_module import DecodedFunction
from .guarded_block_layout import fix_guarded_branches
from .decoded_module import X86_NOPS
from .vector_exit_values import ExitPhi, function_exit_values
from .vector_lift_operands import LiftedOperands, OperandDescriptor, lift_operands
from .vector_lift_uses import register_use_graph
from .vector_lift_values import (
    BlockValues, CallDefinition, CalleeValue, Value, function_value, link_register_body, recover_value_graph, reset_inherited_registers,
)
from .vector_read_loop import ReadLoopAllocation, VirtualReadLoop, assign_float_read, plan_float_read
from .vector_register_coloring import RegisterChoice, RegisterGroupAllocation, allocate_register_groups
from .vector_register_interference import initial_register_constraints, register_allocation_order
from .vector_register_intervals import register_intervals
from .vector_register_regions import number_register_blocks, preservation_regions, register_block_visits
from .vector_register_saves import (
    DiscoveredRegisters, RegisterAccesses, discover_registers, ordinary_region_registers, refine_region_conflicts, register_save_plan,
)
from .vector_uses import terminal_consumers


@dataclass(frozen=True)
class ReadRegisterTarget:
    roots: Sequence[int]
    descriptors: Mapping[str, OperandDescriptor]
    candidates: tuple[tuple[int, ...], tuple[int, ...]]
    integer_aliases: frozenset[int]
    discovery_integers: frozenset[int]
    export_eligible: frozenset[int]
    gprs: frozenset[int]
    partial_registers: frozenset[int]
    low32: Mapping[int, int]
    vector256: Mapping[int, int]
    fallback_call_reads: tuple[int, ...]
    widths: Sequence[int]


@dataclass(frozen=True)
class ReadCallee:
    blocks: Mapping[int, BlockValues]
    outputs: Sequence
    decoded: Mapping[int, Sequence[tuple[int, LiftedOperands]]]


@dataclass
class ReadAllocationAnalysis:
    allocation: ReadLoopAllocation | None
    merges: dict[int, tuple[int, ...]]
    order: tuple[int, ...]
    bounds: dict[int, tuple[int, int]]
    discovered: DiscoveredRegisters
    exit_registers: frozenset[int]
    intervals: dict[int, tuple[tuple[int, int], ...]]
    regions: tuple[tuple[int, int], ...]
    region_registers: frozenset[int]
    ordered_groups: tuple[tuple[int, ...], ...]
    coloring: RegisterGroupAllocation

    @property
    def choices(self) -> dict[int, RegisterChoice]:
        return self.coloring.choices


def _read_predecessors(plan, old_parents):
    join, tail, setup, packed = (b.label for b in plan.function.blocks[-4:])
    scalar_exit = plan.function.blocks[-4].successors[0].target
    parents = dict(old_parents)
    parents[plan.header] = (*(p for p in parents[plan.header] if p != plan.preheader), tail)
    parents[scalar_exit] = (*parents[scalar_exit], join)
    parents.update({join: (packed,), tail: (join, plan.preheader), setup: (plan.preheader,), packed: (setup, packed)})
    return parents


def _read_values(plan, decoded, scalar, parents, calls, physical_count):
    # Virtual IDs identify sparse registers in the DLL. Use the same IDs as symbolic slots here.
    highest = max((*plan.temporaries, *plan.broadcasts, *plan.arithmetic_temporaries))
    seeds = tuple(Value("entry", -1, r) for r in range(highest + 1))
    padding = seeds[physical_count:]
    initial = {}
    for b, state in scalar.items():
        end = state.exit + padding
        reads = state.reads.copy()
        if b == plan.preheader:
            appended = [(i, operands) for i, operands in decoded[b] if i not in reads]
            end, added, _ = link_register_body(b, end, appended, calls)
            reads.update(added)
        initial[b] = BlockValues(state.entry + padding, end, dict(state.merges), reads, state.deferred, state.snapshots)
    join, _, setup, packed = (block.label for block in plan.function.blocks[-4:])
    # At the fourth refresh the join ends in a temporary INT3 with no register effects.
    # The packed counter initialization, register broadcasts and backedge arrive later.
    setup_code = plan.function.blocks[-2].code
    count_init = next(i for i, row in enumerate(setup_code) if row.opcode == "MOV32ri"
                      and row.operands[0][1] == plan.temporaries.packed_count)
    partial_code = {**decoded, join: decoded[join][:1], setup: [(i, op) for i, op in decoded[setup] if i < count_init], packed: ()}
    scalar_exit = plan.function.blocks[-4].successors[0].target
    partial_parents = {**parents, packed: (setup,), scalar_exit: tuple(p for p in parents[scalar_exit] if p != join)}
    for block in plan.function.blocks[-4:]:
        b = block.label
        end, reads, snapshots = link_register_body(b, seeds, partial_code[b], calls)
        initial[b] = BlockValues(seeds, end, {}, reads, False, snapshots)
    partial, _ = recover_value_graph(initial, partial_parents, {plan.function.entry}, partial_code, calls=calls)
    for b in (join, setup, packed):
        before = partial[b]
        added = decoded[b][len(partial_code[b]):]
        end, reads, snapshots = link_register_body(b, before.exit, added, calls)
        partial[b] = BlockValues(before.entry, end, before.merges, {**before.reads, **reads}, before.deferred,
                                 {**before.snapshots, **snapshots})
    restarted = reset_inherited_registers(partial, decoded, calls, seeds)
    settled, _ = recover_value_graph(restarted, parents, {plan.function.entry}, decoded, calls=calls)
    return settled


def _allocator_order(graph, edges):
    # The binary walk visits the last successor first. Register numbering then waits for predecessors.
    pending, seen, walk = [graph.entry], set(), []
    while pending:
        b = pending.pop()
        if b not in seen:
            seen.add(b)
            walk.append(b)
            pending.extend(edges[b])
    owned = tuple(b.label for b in graph.blocks)
    number = {b: i for i, b in enumerate(owned)}
    adjacency = tuple(tuple(number[c] for c in edges[b]) for b in owned)
    visits = register_block_visits(adjacency, tuple(number[b] for b in walk), {number[graph.entry]})
    return tuple(owned[i] for i, ready in visits if ready)


def allocate_float_read(plan: VirtualReadLoop, target: ReadRegisterTarget, caller: int, scalar: Mapping[int, BlockValues],
                        scalar_parents, calls, callees: Mapping[int, ReadCallee], *, discovery_order=None, call_summaries=None,
                        inspect_spills: bool = False) -> ReadAllocationAnalysis:
    """Allocate loop-control, coefficient and arithmetic temporaries from the scalar and widened graphs.

    The supplied scalar states and callee effects come from the unmodified source lift. Callee
    register summaries are optional. Their absence selects the x86 fallback reads during liveness.
    Discovery visits the block-map order independently of the subsequent register numbering.
    With inspect_spills, an exhausted class returns its coloring records and a null physical binding.
    """
    graph = plan.function
    blocks = {b.label: b for b in graph.blocks}
    edges = {b: tuple(e.target for e in block.successors) for b, block in blocks.items()}
    decoded = {b: [(i, lift_operands(row.operands, target.descriptors[row.opcode], target.roots))
                   for i, row in enumerate(block.code) if row.opcode not in X86_NOPS] for b, block in blocks.items()}
    parents = _read_predecessors(plan, scalar_parents)
    settled = _read_values(plan, decoded, scalar, parents, calls, len(target.roots))
    outputs = function_exit_values(tuple(settled), edges, {b: st.exit for b, st in settled.items()})
    states = {rva: (callee.blocks, callee.outputs) for rva, callee in callees.items()}
    uses = register_use_graph({**states, caller: (settled, outputs)})
    merges = {b: tuple(reversed(st.merges)) for b, st in settled.items()}
    call_summaries = {} if call_summaries is None else call_summaries
    survey = []
    for b in (blocks if discovery_order is None else discovery_order):
        for i, op in decoded[b]:
            if (b, i) in calls:
                if (b, i) in call_summaries:
                    survey.append(call_summaries[b, i])
            else:
                survey.append(RegisterAccesses(((op.primary,) if op.primary else ()) + op.additional, op.reads))
    discovered = discover_registers(survey, target.discovery_integers)
    order = _allocator_order(graph, edges)
    bounds = number_register_blocks(order, {b: len(merges[b]) + len(decoded[b]) for b in blocks})
    exit_registers, scans, region_rows = set(), {}, []
    functions = {rva: callee.decoded for rva, callee in callees.items()}
    functions[caller] = decoded
    primary = {(f, b, i): op.primary for f, body in functions.items() for b, rows in body.items() for i, op in rows}

    def producer_primary(value):
        owner = caller
        while isinstance(value, CalleeValue):
            owner, value = value.function, value.source
        if isinstance(value, (CallDefinition, ExitPhi)):
            return value.register
        return primary[owner, value.block, value.index] if value.kind == "instruction" else value.index

    join, tail, setup, _ = (b.label for b in graph.blocks[-4:])
    member_reads = [()] * len(merges[plan.preheader]) + [op.indices for _, op in decoded[plan.preheader]]
    regions = preservation_regions(bounds, edges, setup, join, tail, (plan.preheader,), member_reads)
    fallback = RegisterAccesses((), target.fallback_call_reads)
    for b in blocks:
        scans[b] = []
        for index, (i, op) in enumerate(decoded[b], start=len(merges[b])):
            position = bounds[b][0] + 8 * index
            node = function_value(caller, Value("instruction", b, i))
            if op.primary in target.export_eligible and not terminal_consumers(node, uses.values):
                exit_registers.add(target.roots[op.primary])
            if (b, i) in calls:
                access = call_summaries.get((b, i), fallback)
            else:
                partial = op.primary in target.gprs and op.raw_definition in target.partial_registers
                defs = ((op.primary,) if op.primary and not partial else ()) + op.additional
                access = RegisterAccesses(defs, op.reads)
            scans[b].append((position, access))
            inputs = tuple(producer_primary(value) for value in settled[b].reads[i])
            region_rows.append((position, op.primary, inputs))
    intervals, _ = register_intervals(order, edges, bounds, scans, discovered.registers, exit_registers)
    touched = ordinary_region_registers(region_rows, regions)
    initial = initial_register_constraints(intervals, target.integer_aliases)
    refined, preserved = refine_region_conflicts(intervals, regions, touched, initial, frozenset().union(*target.candidates))
    groups = register_allocation_order(intervals, refined)
    picked = allocate_register_groups(groups, target.candidates, refined)
    if picked.spills and not inspect_spills:
        raise ValueError("This read-loop assignment requires a spill")
    allocation = None
    if not picked.spills:
        assignments = {v: choice.physical for v, choice in picked.choices.items()}
        exempt = discovered.exempt_integers | discovered.exempt_other
        saved = register_save_plan(preserved, assignments.values(), exempt, target.vector256)
        divisor, remainder, rounded, resume, count, index = (assignments[r] for r in plan.temporaries)
        packed = graph.blocks[-1].code[0].operands[0][1]
        broadcasts = tuple(assignments[r] for r in plan.broadcasts)
        values = tuple(target.low32[assignments[r]] if r & 3 == 0 else assignments[r] for r in plan.arithmetic_temporaries)
        allocation = ReadLoopAllocation(rounded, target.low32[rounded], resume, target.low32[count], index, packed, saved,
                                        divisor, remainder, broadcasts, values)
    return ReadAllocationAnalysis(allocation, merges, order, bounds, discovered, frozenset(exit_registers),
                                  intervals, regions, touched, groups, picked)


def lower_allocated_float_read(source: DecodedFunction, preheader: int, header: int, registers: Mapping[str, int],
                               target: ReadRegisterTarget, caller: int, scalar: Mapping[int, BlockValues],
                               scalar_parents, calls, callees: Mapping[int, ReadCallee], *, invariant_sources=None,
                               call_summaries=None) -> tuple[DecodedFunction, ReadAllocationAnalysis]:
    """Lower an admitted read with source semantics. Keep its scalar graph when a physical binding is unavailable."""
    plan = plan_float_read(source, preheader, header, registers, invariant_sources=invariant_sources)
    analysis = allocate_float_read(plan, target, caller, scalar, scalar_parents, calls, callees,
                                   call_summaries=call_summaries, inspect_spills=True)
    if analysis.allocation is None:
        return fix_guarded_branches(source), analysis
    return assign_float_read(plan, registers, analysis.allocation), analysis
