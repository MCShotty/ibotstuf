"""Score register and stack dependencies and recover scalar lanes in a profiled natural loop."""

from dataclasses import dataclass, replace

from . import false_dependencies as fd
from .decoded_call_promotion import annotation_value
from .dependency_resource_order import dependency_resource_buckets
from .inline_traversal import INDIRECT_BRANCH_OPCODES
from .vector_lift_operands import OperandDescriptor


@dataclass(frozen=True)
class ScalarDependencyRegisters:
    roots: tuple[int, ...]
    aliases: tuple[frozenset[int], ...]
    descriptors: dict[str, OperandDescriptor]
    flags: dict[str, int]
    memory_operands: dict[str, int]
    tracked: frozenset[int]
    xmm: frozenset[int]
    xmm15: int
    rcx: int
    rsp: int


@dataclass(frozen=True)
class DependencyCall:
    block: int
    row: int
    entry: int
    returns: tuple[tuple[int, int], ...]


def select_dependency_callee(callee, describe, jump_table_tag):
    """Keep the portion of a direct callee that can contribute to the caller's dependency region."""
    returns, nonreturning = [], []
    for i, block in enumerate(callee.blocks):
        last = next((j for j in reversed(range(len(block.code))) if not describe(block.code[j]).pseudo), None)
        if last is None:
            return None
        row = block.code[last]
        info = describe(row)
        table = annotation_value(row, jump_table_tag) if jump_table_tag is not None else None
        kind = fd.false_dependency_callee_exit(len(block.successors), has_instruction=True, returns=info.returns,
                                               tail_call=info.tail, indirect_branch=row.opcode in INDIRECT_BRANCH_OPCODES,
                                               jump_table_address=table or 0)
        if kind == fd.CalleeExit.REJECT:
            return None
        if kind == fd.CalleeExit.RETURN:
            returns.append((i, last))
        elif kind == fd.CalleeExit.NON_RETURNING:
            nonreturning.append(i)

    indices = range(len(callee.blocks))
    excluded = []
    if nonreturning:
        ordinals = {b.label: i for i, b in enumerate(callee.blocks)}
        successors = [tuple(ordinals[e.target] for e in b.successors) for b in callee.blocks]
        rows, cfi, cursor = [], set(), 0
        for block in callee.blocks:
            group = range(cursor, cursor + len(block.code))
            rows.append(group)
            cfi.update(n for n, row in zip(group, block.code, strict=True) if row.opcode == 'CFI_INSTRUCTION')
            cursor = group.stop
        _, before = fd.false_dependency_postdominators(rows, successors, set(indices), cfi)
        for exit_index in nonreturning:
            exit_bit = 1 << rows[exit_index][-1]
            excluded.append({i for i in indices if before[rows[i][-1]] & exit_bit})
    nested = {i for i in indices if any(describe(row).calls for row in callee.blocks[i].code)}
    admitted, retained = fd.false_dependency_callee_blocks(indices, excluded, nested)
    return admitted, sorted(retained), returns, nonreturning


def register_access(row, registers):
    desc = registers.descriptors[row.opcode]
    read = fd.false_dependency_register_reads(row, registers.aliases, explicit_definitions=desc.explicit_definitions,
                                              implicit_reads=desc.implicit_reads, repeat_register=registers.rcx,
                                              prefix_or_cfi=False)
    reads = {registers.roots[r] for r in read if r}
    definitions = set(desc.implicit_definitions)
    definitions.update(r for k, r in row.operands[:desc.explicit_definitions] if k == 1)
    touched = {registers.roots[a] for r in definitions for a in registers.aliases[r] if a}
    return tuple(sorted(reads & registers.tracked)), touched


def analyze_register_loop(blocks, registers, options=fd.DEFAULT_OPTIONS, *, calls=()):
    """Solve the loop's instruction graph and score the effect of cutting each scalar merge operand."""
    # Block and instruction positions start at 1. Zero and the external entry marker are reserved.
    initial_block, anchor = len(blocks) + 1, -1
    members = {block.label: i for i, block in enumerate(blocks, 1)}
    starts, ends, counts = {}, {}, {}
    next_row = 1
    for i, block in enumerate(blocks, 1):
        if not block.code:
            raise NotImplementedError('Empty block in an active scalar dependency loop')
        starts[i] = next_row
        next_row += len(block.code)
        ends[i], counts[i] = next_row - 1, block.count
    outgoing = {i: tuple(members[e.target] for e in b.successors if e.target in members)
                for i, b in enumerate(blocks, 1)}
    incoming_blocks = {i: [] for i in starts}
    for source, successors in outgoing.items():
        for target in successors:
            incoming_blocks[target].append(source)

    def location(position):
        label, index = position
        row = index - starts[label]
        return row if len(blocks) == 1 else [label - 1, row]

    entries, callers, returns, returning_to = {}, {}, {}, {}
    for call in calls:
        site = starts[members[call.block]] + call.row
        entries[site] = ()
        if call.entry in members:
            entry = starts[members[call.entry]]
            entries[site] = (entry,)
            callers[entry] = site
        returns[site] = tuple(starts[members[b]] + row for b, row in call.returns)
        returning_to.update((end, site) for end in returns[site])

    successors = {}
    for i in starts:
        for index in range(starts[i], ends[i] + 1):
            successors[index] = (index + 1,) if index < ends[i] else tuple(starts[q] for q in outgoing[i])
    stack_flow, instructions = {}, {}
    for i, block in enumerate(blocks, 1):
        for index, row in enumerate(block.code, starts[i]):
            predecessors = (index - 1,) if index > starts[i] else tuple(ends[p] for p in incoming_blocks[i])
            predecessors = tuple(source for p in predecessors for source in returns.get(p, (p,)))
            if index in callers:
                predecessors += (callers[index],)
            following = entries.get(index, successors[returning_to.get(index, index)])
            reads, touched = register_access(row, registers)
            admitted = index in entries if registers.flags[row.opcode] & (1 << 7) else None
            adjustment = fd.false_dependency_stack_adjustment(row, registers.rsp, writes_rsp=registers.rsp in touched,
                                                               admitted_callee=admitted,
                                                               returns=bool(registers.flags[row.opcode] & (1 << 5)))
            stack_flow[index] = fd.StackFlowPoint(predecessors, following, adjustment)
            instructions[index] = (i, row, reads, touched, admitted)

    complete, _, offsets = fd.solve_false_dependency_stack_flow(stack_flow, starts[1], options.max_iterations)
    if not complete:
        return blocks, dict(stack_analysis='iteration_limit')
    points, uses, references, slots = {}, {}, [], set()
    for index, (label, row, reads, touched, admitted) in instructions.items():
        accepted, access = fd.false_dependency_stack_reference(row, offsets[index][0], registers.rsp,
                                                               registers.memory_operands.get(row.opcode))
        position = (label, index)
        if not accepted:
            return blocks, dict(stack_analysis='rejected', row=location(position), opcode=row.opcode,
                                stack_slots=sorted(slots), stack_references=references)
        if access is not None:
            references.append(dict(row=location(position), **access._asdict()))
            slots.add((access.offset, access.width))
        writes, stack = fd.false_dependency_resource_writes(row.opcode, registers.tracked, touched, access, admitted_call=admitted)
        flow = stack_flow[index]
        points[index] = fd.DependencyFlowPoint(label, counts[label], index == ends[label], flow.sources, flow.successors,
                                              writes, stack)
        uses[index] = fd.DependencyUse(position, reads, access.offset if access and not access.store else None)

    empty = fd.DependencyDefinition()
    base = fd.DependencyState(0, dict.fromkeys(registers.tracked, empty), dict.fromkeys((offset for offset, _ in slots), empty))
    complete, _, states = fd.solve_false_dependency_dataflow(base, points, starts[1], initial_block=initial_block,
                                                             anchor=anchor, max_iterations=options.max_iterations)
    if not complete:
        return blocks, dict(dependency_analysis='iteration_limit')
    incoming = {i: state[0] for i, state in states.items()}
    exits = {i: states[end][1].block for i, end in ends.items()}
    eligible = set(incoming_blocks[1])
    diagnostics = {}
    if calls:
        marker = exits[1]
        diagnostics['chain_marker'] = dict(block=marker-1 if marker in starts else None,
                                           eligible=sorted(i-1 for i in eligible), accepted=marker in eligible)
    complete, _, carried = fd.collect_false_dependency_uses(uses.values(), incoming, counts, exits, eligible,
                                                            entry_block=1, initial_block=initial_block,
                                                            anchor=anchor, max_iterations=options.max_iterations)
    if not complete:
        return blocks, dict(chain_collection='stopped', **diagnostics)
    order = tuple(r for r in dependency_resource_buckets(carried) if r is not None)
    positions = tuple(use.position for use in uses.values())

    def score(cuts):
        complete, _, path = fd.score_false_dependency_region(starts[1], order, positions, uses, incoming, cuts,
                                                             anchor=anchor, max_iterations=options.max_iterations)
        assert complete
        return path

    baseline = score(set())
    report = dict(carried_registers=[r for kind, r in order if kind == 0], baseline_path=[location(p) for p in baseline],
                  trials=[], **diagnostics)
    if references:
        report.update(stack_slots=sorted(slots), stack_references=references, carried_resources=list(order))
    for position in baseline:
        label, index = position
        block = blocks[label - 1]
        i = index - starts[label]
        rows = block.code
        row = rows[i]
        lanes = fd.scalar_merge_source(row.opcode)
        if lanes is None:
            continue
        destination, source = row.operands[0][1], row.operands[lanes.operand][1]
        trial = score({(position, (0, registers.roots[source]))})
        decision = dict(row=location(position), path=[location(p) for p in trial], installed=False)
        report['trials'].append(decision)
        if not fd.false_dependency_score_eligible(len(baseline), len(trial), options):
            continue
        edited = list(rows)
        if not options.no_register_recovery:
            restore = fd.restore_vector_lanes(source, destination, lanes.begin, lanes.end, registers.xmm)
            if restore is None:
                continue
            boundary = next((n for n in range(i+1, len(rows))
                             if not fd.can_delay_scalar_restore(rows[n], lanes, source, destination, registers.roots)), len(rows))
            edited.insert(boundary, restore)
            decision['restore_before'] = boundary
        edited[i] = fd.replace_scalar_merge_source(row, lanes, registers.xmm15)
        assert edited[i] is not None
        decision['installed'] = True
        result = list(blocks)
        result[label - 1] = replace(block, code=tuple(edited))
        return tuple(result), report
    return blocks, report
