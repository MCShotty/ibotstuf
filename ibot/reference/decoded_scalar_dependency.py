"""Score register dependencies and recover scalar lanes in a single-block natural loop."""

from dataclasses import dataclass, replace

from . import false_dependencies as fd
from .dependency_resource_order import dependency_resource_buckets
from .vector_lift_operands import OperandDescriptor


@dataclass(frozen=True)
class ScalarDependencyRegisters:
    roots: tuple[int, ...]
    aliases: tuple[frozenset[int], ...]
    descriptors: dict[str, OperandDescriptor]
    flags: dict[str, int]
    tracked: frozenset[int]
    xmm: frozenset[int]
    xmm15: int
    rcx: int


def analyze_register_loop(block, registers, options=fd.DEFAULT_OPTIONS):
    """Derive the reaching definitions and score the effect of cutting a scalar merge operand."""
    rows = block.code
    # Positions in this one-block graph use 1-based instruction ordinals. The anchor lives outside it.
    label, initial_block, anchor = 1, 2, -1
    points, uses = {}, {}
    for i, row in enumerate(rows, 1):
        if registers.flags[row.opcode] & 0x180000:
            raise NotImplementedError('Memory accesses in an active scalar dependency loop')
        desc = registers.descriptors[row.opcode]
        read = fd.false_dependency_register_reads(row, registers.aliases, explicit_definitions=desc.explicit_definitions,
                                                  implicit_reads=desc.implicit_reads, repeat_register=registers.rcx,
                                                  prefix_or_cfi=False)
        reads = {registers.roots[r] for r in read if r}
        uses[i] = fd.DependencyUse((label, i), tuple(sorted(reads & registers.tracked)))
        defs = set(desc.implicit_definitions)
        defs.update(r for k, r in row.operands[:desc.explicit_definitions] if k == 1)
        touched = {registers.roots[a] for r in defs for a in registers.aliases[r] if a}
        writes, stack = fd.false_dependency_resource_writes(row.opcode, registers.tracked, touched, None)
        previous = i - 1 if i > 1 else len(rows)
        following = i + 1 if i < len(rows) else 1
        points[i] = fd.DependencyFlowPoint(label, block.count, i == len(rows), (previous,), (following,), writes, stack)

    base = fd.DependencyState(0, dict.fromkeys(registers.tracked, fd.DependencyDefinition()), {})
    complete, _, states = fd.solve_false_dependency_dataflow(base, points, 1, initial_block=initial_block,
                                                             anchor=anchor, max_iterations=options.max_iterations)
    assert complete
    incoming = {i: state[0] for i, state in states.items()}
    exits = {label: states[len(rows)][1].block}
    complete, _, carried = fd.collect_false_dependency_uses(uses.values(), incoming, {label: block.count}, exits, {label},
                                                            entry_block=label, initial_block=initial_block,
                                                            anchor=anchor, max_iterations=options.max_iterations)
    assert complete
    order = tuple(r for r in dependency_resource_buckets(carried) if r is not None)
    positions = tuple(use.position for use in uses.values())

    def score(cuts):
        complete, _, path = fd.score_false_dependency_region(1, order, positions, uses, incoming, cuts, anchor=anchor,
                                                             max_iterations=options.max_iterations)
        assert complete
        return path

    baseline = score(set())
    report = dict(carried_registers=[r for _, r in order], baseline_path=[i-1 for _, i in baseline], trials=[])
    for position in baseline:
        i = position[1] - 1
        row = rows[i]
        lanes = fd.scalar_merge_source(row.opcode)
        if lanes is None:
            continue
        destination, source = row.operands[0][1], row.operands[lanes.operand][1]
        trial = score({(position, (0, registers.roots[source]))})
        decision = dict(row=i, path=[n-1 for _, n in trial], installed=False)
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
        return replace(block, code=tuple(edited)), report
    return block, report
