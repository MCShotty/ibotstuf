"""Select jump-table targets and materialize their guards on the decoded control-flow graph."""

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import NamedTuple

from .control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from .decoded_call_promotion import OFFSET_TAG, REGISTER, RIP, SYMBOL, annotation_value, set_annotation
from .decoded_module import DecodedBlock, DecodedFunction
from .msvc_sort import msvc_sort
from .promotion import (
    ProfiledEdge, PromotionOptions, TargetPrefix, TargetProfile, fix_jump_table_promotion_layout, frequency_prefix,
    mispredict_prefix, plan_index_promotion, trial_target_count,
)
from .x86_shortening import IMMEDIATE, Instruction, prime_operand_count


class JumpTableTarget(NamedTuple):
    label: int
    indices: tuple[int, ...]
    count: int
    misses: int


def movable_index_fetches(code: Sequence[Instruction], related_tag: int, lea_tag: int, *,
                          live_out: int | None = None, always_move_lea: bool = False) -> tuple[int, ...]:
    """Find the fetches to move once an aggressive index rewrite has qualified."""
    registers = set()
    moved = []
    for index in range(len(code) - 1, -1, -1):
        row = code[index]
        if annotation_value(row, related_tag) is not None:
            moved.append(index)
            registers.clear()
            continue
        operands = row.operands[:prime_operand_count(row.operands)]
        if annotation_value(row, lea_tag) is not None:
            kind, result = operands[0]
            assert kind == REGISTER
            if result not in registers and (always_move_lea or live_out is not None and not live_out & (1 << result)):
                moved.append(index)
        registers.update(value for kind, value in operands if kind == REGISTER)
    return tuple(reversed(moved))


def rank_jump_table_targets(labels: Sequence[int], profiles: Mapping[int, tuple[int, int]], *,
                            symbol_order: Mapping[int, int] | None = None) -> list[JumpTableTarget]:
    """Rank one bound subtable. Each eligible symbol has the profile of its first matching successor."""
    slots = [(label, index) for index, label in enumerate(labels) if label in profiles]
    if symbol_order is None:
        msvc_sort(slots, lambda a, b: a[0] < b[0])
    else:
        msvc_sort(slots, lambda a, b: symbol_order[a[0]] < symbol_order[b[0]])
    indices = defaultdict(list)
    for label, index in slots:
        indices[label].append(index)
    groups = [JumpTableTarget(label, tuple(cases), *profiles[label]) for label, cases in indices.items()]
    return sorted(groups, key=lambda t: (-t.count, len(t.indices), -t.misses))


def pic_frequency_prefixes(
    ranked: Sequence[JumpTableTarget], site_count: int, *, general_limit: int = 3, override: int = 0,
    total_percent: int = 5, remaining_percent: int = 30,
) -> tuple[TargetPrefix, ...]:
    """Return successive frequency decisions for a PIC jump that starts in index mode.

    Reaching a qualifying shared destination restarts the scan in target mode.
    A shared destination past a frequency cutoff or the trial limit leaves the index decision intact.
    """
    profiles = [TargetProfile(t.count, t.misses, len(t.indices)) for t in ranked]
    trial = trial_target_count(len(profiles), general_limit, override)
    args = profiles, site_count, trial, total_percent, remaining_percent
    target = frequency_prefix(*args, by_target=True)
    if all(len(t.indices) == 1 for t in ranked[:target.length]):
        return (target,)
    return frequency_prefix(*args, by_target=False), target


def selected_index_guards(ranked: Sequence[JumpTableTarget], site_count: int,
                          options: PromotionOptions) -> tuple[int, int]:
    """Return the number of destination groups and index comparisons built with the stock address-guard options."""
    if options.use_mispredicts:
        trial = trial_target_count(len(ranked), options.general_limit, options.jump_table_limit)
        targets = [TargetProfile(t.count, t.misses, len(t.indices)) for t in ranked]
        selected = mispredict_prefix(targets, site_count, trial, options.minimum_miss_percent).length
        # Intel tests the number of comparisons before starting each group. It emits every index in that group.
        groups = guards = 0
        for target in ranked:
            if guards >= selected:
                break
            groups += 1
            guards += len(target.indices)
        return groups, guards
    attempts = pic_frequency_prefixes(ranked, site_count, general_limit=options.general_limit,
                                      override=options.jump_table_limit, total_percent=options.jump_table_total_percent,
                                      remaining_percent=options.jump_table_remaining_percent)
    if len(attempts) == 1 and attempts[0].passes_miss_threshold(site_count, options.minimum_miss_percent):
        return attempts[0].length, attempts[0].length
    return 0, 0


def rewrite_jump_table_indices(
    function: DecodedFunction, label: int, ranked: Sequence[JumpTableTarget], selected: int,
    new_labels: Sequence[int], *, index_register: int, fetch_rows: Sequence[int] = (),
) -> DecodedFunction:
    """Build the index guard chain and move the indicated fetch instructions to its indirect fallback.

    The ranked counts cover all destinations, including those after the selected prefix. Labels for
    the added blocks are in builder order. Fetch positions refer to rows before the terminal jump.
    """
    if not 0 <= selected <= len(ranked):
        raise ValueError("Selection must be a prefix of the ranked destinations")
    if not selected:
        return function
    block = {b.label: b for b in function.blocks}[label]
    if not block.code or block.code[-1].opcode not in ("JMP64r", "JMP64m"):
        raise ValueError("Expected a terminal indirect jump")
    jump_index = len(block.code) - 1
    fetch = tuple(fetch_rows)
    if fetch != tuple(sorted(set(fetch))) or any(i < 0 or i >= jump_index for i in fetch):
        raise ValueError("Fetch positions must be distinct source rows in program order")
    targets = [(t.label, case) for t in ranked[:selected] for case in t.indices]
    plan = plan_index_promotion(index_register, targets, fetch, jump_index)
    if plan is None or not plan.guards:
        return function
    comparisons = []
    for guard in plan.guards:
        operands = ((REGISTER, index_register), (IMMEDIATE, guard.index))
        comparisons.append((guard.destination, Instruction(guard.compare_opcode, 0, block.code[-1].location, operands)))
    return _rewrite_guards(function, block, ranked, comparisons, new_labels, plan.fallback_instructions, by_target=False)


def rewrite_jump_table_target_slots(
    function: DecodedFunction, label: int, ranked: Sequence[JumpTableTarget],
    slot_labels: Sequence[int], new_labels: Sequence[int],
) -> DecodedFunction:
    """Compare a register jump's computed address to one memory slot per promoted destination."""
    if len(slot_labels) > len(ranked) or len(slot_labels) != len(new_labels):
        raise ValueError("Expected one block and one slot for each selected destination")
    if not slot_labels:
        return function
    block = {b.label: b for b in function.blocks}[label]
    if not block.code or block.code[-1].opcode != "JMP64r":
        raise ValueError("Expected a terminal register-indirect jump")
    jump = block.code[-1]
    register = jump.operands[0]
    if register[0] != REGISTER or not register[1]:
        raise ValueError("Expected a jump target register")
    comparisons = []
    for target, slot in zip(ranked[:len(slot_labels)], slot_labels, strict=True):
        operands = (register, (REGISTER, RIP), (IMMEDIATE, 1), (REGISTER, 0), (SYMBOL, slot), (REGISTER, 0))
        comparisons.append((target.label, Instruction("CMP64rm", 0, jump.location, operands)))
    return _rewrite_guards(function, block, ranked, comparisons, new_labels, (len(block.code) - 1,), by_target=True)


def _rewrite_guards(function, block, ranked, comparisons, new_labels, fallback_rows, *, by_target):
    label = block.label
    generated = tuple(new_labels)
    if (len(generated) != len(comparisons) or len(set(generated)) != len(generated)
            or not set(generated).isdisjoint(function.layout)):
        raise ValueError("Expected one fresh block label for each guard")
    previous_edges = tuple(ProfiledEdge(label, e.target, UNKNOWN_COUNT if e.samples is None else e.samples,
                                        UNKNOWN_COUNT if e.misses is None else e.misses) for e in block.successors)
    profiles = tuple(TargetProfile(t.count, t.misses, len(t.indices)) for t in ranked)
    layout = fix_jump_table_promotion_layout(label, block.count, profiles, tuple(t.label for t in ranked),
                                             generated, previous_edges, by_target=by_target)
    jump = block.code[-1]
    offset = annotation_value(jump, OFFSET_TAG)

    def located(row):
        return row if offset is None else set_annotation(row, OFFSET_TAG, offset)

    prefix = tuple(row for i, row in enumerate(block.code[:-1]) if i not in fallback_rows)
    replacement = []
    counts = (layout.source_count, *layout.block_counts)
    for i, (guard_label, (target, compare)) in enumerate(zip((label, *generated[:-1]), comparisons, strict=True)):
        branch = Instruction("JCC_1", 0, jump.location, ((SYMBOL, target), (IMMEDIATE, 4)))
        taken, fall = layout.guard_edges[2 * i:2 * i + 2]
        edges = (Edge(taken.target, EdgeKind.TAKEN, taken.count, taken.misses),
                 Edge(fall.target, EdgeKind.FALLTHROUGH, fall.count, fall.misses))
        replacement.append(DecodedBlock(guard_label, (*prefix, located(compare), located(branch)), counts[i], edges))
        prefix = ()
    fallback_edges = tuple(replace(old, samples=new.count, misses=new.misses)
                           for old, new in zip(block.successors, layout.fallback_edges, strict=True))
    # The original fetches are inserted only after the guard builder assigns its offsets.
    fallback_code = tuple(block.code[i] for i in fallback_rows)
    replacement.append(DecodedBlock(generated[-1], fallback_code, counts[-1], fallback_edges, block.dynamic_branch))
    position = function.blocks.index(block)
    following = function.layout.index(label) + 1
    return replace(function, blocks=(*function.blocks[:position], *replacement, *function.blocks[position + 1:]),
                   layout=(*function.layout[:following], *generated, *function.layout[following:]))
