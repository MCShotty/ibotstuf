"""Schedule Intel's late vector passes and specialize paired loops from their decoded profile."""

from collections import Counter
from dataclasses import replace

from .control_flow import Edge, EdgeKind, UNKNOWN_COUNT
from .decoded_liveness import EFLAGS
from .decoded_module import DecodedBlock
from .decoded_region_rewrite import reachable_labels
from .devectorization import (DEFAULT_BLOCK_THRESHOLD, CleanupFacts, dead_instruction_indices, deferred_zero_indices,
                              dominator_cold_edge_index, linear_merge_candidate, one_sided_branch_index)
from .guarded_block_layout import JCC, JMP, fix_guarded_branches
from .inline_module import _label_generator
from .inline_traversal import PUSH_OPCODES
from .late_vector_spills import hoist_loop_spills, remove_loop_spills, selected_loop_bodies
from .late_vector_widening import widen_loop
from .loop_analysis import analyze_natural_loops
from .ntstore import ARITHMETIC_OPCODES


DEVECTOR = 'AngelFireDeVector'
REVECTOR = 'AngelFireReVectorizer'


def loop_peak(counts):
    """The comparison reads 64 bits, but the running maximum is held in a 32-bit register."""
    peak = 0
    for count in counts:
        if count > peak:
            peak = count & 0xffffffff
    return peak


def _scheduled_checks(name, owner, fn, dominators, accepted):
    counts = {block.label: block.count for block in fn.blocks}
    analysis = analyze_natural_loops(fn.control_flow(), counts, fn.count, fn.profile_quality,
                                     dominator_parents=dominators)
    membership = dict(analysis.membership)
    parents = dict(analysis.dominators)
    by_header = {}

    def visit(loop):
        by_header[loop.blocks[0]] = loop
        for child in loop.children:
            visit(child)

    for root in analysis.roots:
        visit(root)
    physical = {block: i for i, block in enumerate(fn.layout)}
    if name == DEVECTOR:
        # A rejected loop can be retried from each nonempty owned block.
        headers = () if fn.excluded else (membership[b.label] for b in fn.blocks if b.code and b.label in membership)
        limit = 40
    else:
        headers = by_header
        limit = 11
    for header in headers:
        if header in accepted:
            continue
        loop = by_header[header]
        size, children = len(loop.blocks), len(loop.children)
        peak = loop_peak(counts[label] for label in loop.blocks)
        if size > limit:
            reason = 'block_limit'
        elif peak < 30_000:
            reason = 'sample_threshold'
        elif children != 2:
            reason = 'child_count'
        else:
            reason = 'inspect_children'
        yield (owner, physical[header], size, children, peak, reason), loop, parents


def loop_checks(functions, dominators=None):
    """Read the initial checks without applying either late pass."""
    return {name: Counter(row for owner, fn in functions.items()
                          for row, _, _ in _scheduled_checks(name, owner, fn, (dominators or {}).get(owner), set()))
            for name in (DEVECTOR, REVECTOR)}


def _pair(name, loop, blocks, classes):
    de = name == DEVECTOR
    if any(child.children or de and len(child.blocks) != 1 for child in loop.children):
        return None
    children = [blocks[label] for child in loop.children for label in child.blocks]

    def qualifies(row):
        info = classes[row.opcode]
        return info.vector and not info.excluded and (de or not info.re_excluded)

    vectors = [block for block in children if any(map(qualifies, block.code))]
    if de:
        hot = [b for b in children if b.count]
        if not hot or not vectors or any(b.count for b in vectors):
            return None
        source, partner = vectors[-1], hot[-1]
    else:
        if len(vectors) != 1:
            return None
        source, = vectors
        partner = next(b for b in children if b != source)
        if len(source.code) > 100 or source.count < max(30_000, partner.count):
            return None
    families = {classes[row.opcode].family for row in source.code if qualifies(row)} - {0}
    if any(classes[row.opcode].family in families for row in partner.code):
        return source, partner
    return None


def _common_dominator(first, second, parents):
    ancestors = set()
    while first is not None:
        ancestors.add(first)
        first = parents[first]
    while second is not None and second not in ancestors:
        second = parents[second]
    return second


def _branch_profile(block, flags):
    conditional = tuple(flags[i.opcode] & 0xd00 == 0x400 for i in block.code)
    counts = tuple(UNKNOWN_COUNT if e.samples is None else e.samples for e in block.successors)
    return conditional, counts


def _retire_unreachable(fn, blocks):
    reachable = reachable_labels(fn, blocks)
    retired = [label for label in fn.layout if label not in reachable]
    return replace(fn, blocks=tuple(block for label, block in blocks.items() if label in reachable),
                   layout=tuple(label for label in fn.layout if label in reachable)), retired


def merge_pruned_blocks(fn):
    """Append one eligible block at a time, retaining the predecessor's edge profile."""
    states = {b.label: b.exception_state for b in fn.blocks}
    merges = []
    while (pair := linear_merge_candidate(fn.control_flow(), states)) is not None:
        predecessor, target = pair
        if predecessor == target:
            raise NotImplementedError('The native merge scan would revisit the same self-edge')
        blocks = {b.label: b for b in fn.blocks}
        earlier, later = blocks[predecessor], blocks[target]
        edge = replace(earlier.successors[0], target=later.successors[0].target)
        blocks[predecessor] = replace(earlier, code=earlier.code + later.code, successors=(edge,))
        fn, _ = _retire_unreachable(fn, blocks)
        merges.append(pair)
    return fn, merges


def _cleanup_pruned(fn, opcodes, descriptors, flags, aliases):
    blocks, removed = [], []
    for block in fn.blocks:
        rows = block.code
        successors = {edge.target for edge in block.successors}
        while block.count >= DEFAULT_BLOCK_THRESHOLD:
            facts = []
            for row in rows:
                desc = descriptors[row.opcode]
                first = next((reg for k, reg in row.operands[:desc.explicit_definitions] if k == 1), 0)
                op = opcodes[row.opcode]
                compare = op in ARITHMETIC_OPCODES[0] or op in ARITHMETIC_OPCODES[1]
                target = next((value for kind, value in row.operands if kind == 5), None)
                facts.append(CleanupFacts(first, compare, EFLAGS in desc.implicit_definitions,
                                          bool(flags[row.opcode] & (1 << 10)), target))
            indices = dead_instruction_indices(rows, facts, successors, aliases)
            if not indices:
                break
            retained = list(rows)
            for index in indices:
                removed.append((block.label, retained.pop(index).opcode))
            rows = tuple(retained)
        blocks.append(replace(block, code=rows))
    return replace(fn, blocks=tuple(blocks)), removed


def _move_loop_zeroes(fn, loops, fragments, flags, aliases, labels):
    blocks = {b.label: b for b in fn.blocks}
    layout = list(fn.layout)
    moves = []
    for loop in loops:
        for label in loop.blocks:
            guard = blocks[label]
            if len(guard.successors) != 2:
                continue
            conditional, counts = _branch_profile(guard, flags)
            if one_sided_branch_index(guard.count, conditional, counts) is None:
                continue
            selected = deferred_zero_indices(guard.code, aliases)
            if not selected:
                continue
            transfer = tuple(guard.code[i] for i in selected)
            remaining = tuple(row for i, row in enumerate(guard.code) if i not in selected)
            cold = counts.index(0)
            previous = guard.successors[cold].target
            hot = guard.successors[1 - cold].target
            fresh = labels()
            edges = list(guard.successors)
            edges[cold] = replace(edges[cold], target=fresh, samples=0, misses=0)
            blocks[label] = replace(guard, code=remaining, successors=tuple(edges))
            blocks[hot] = replace(blocks[hot], code=(*reversed(transfer), *blocks[hot].code))
            # The helper adopts the new block after the last *owned* block in both vectors.
            last_owned = next(reversed(blocks))
            layout.insert(layout.index(last_owned) + 1, fresh)
            fragments[fresh] = fragments[last_owned]
            blocks[fresh] = DecodedBlock(fresh, transfer, 0, (Edge(previous, EdgeKind.JUMP, 0, 0),))
            moves.append(dict(guard=label, hot=hot, cold=previous, temporary=fresh,
                              opcodes=[row.opcode for row in transfer]))
    if moves:
        fn = replace(fn, blocks=tuple(blocks.values()), layout=tuple(layout))
        fn = fix_guarded_branches(fn, fragments=fragments)
    return fn, moves


def _prune(fn, loops, dominators, fragments, flags, aliases, labels):
    fn, moves = _move_loop_zeroes(fn, loops, fragments, flags, aliases, labels)
    blocks = {b.label: b for b in fn.blocks}
    cuts = []
    for header in dominators:
        guard = blocks[header]
        if len(guard.successors) != 2:
            continue
        conditional, counts = _branch_profile(guard, flags)
        targets = tuple(blocks[e.target].count for e in guard.successors)
        cold = dominator_cold_edge_index(guard.count, conditional, counts, targets)
        if cold is None:
            continue
        removed, survivor = guard.successors[cold], guard.successors[1 - cold]
        code = guard.code[:-1] if guard.code[-1].opcode in JMP else guard.code
        if code[-1].opcode not in JCC:
            raise NotImplementedError('Late edge pruning reached a non-JCC terminator')
        blocks[header] = replace(guard, code=code[:-1], successors=(replace(survivor, kind=EdgeKind.JUMP),))
        cuts.append((header, removed.target, survivor.target))
    if not cuts:
        return fn, [], [], moves
    # Branch repair sees the pre-retirement layout, including any temporary block.
    fn = fix_guarded_branches(replace(fn, blocks=tuple(blocks.values())), fragments=fragments)
    blocks = {b.label: b for b in fn.blocks}
    fn, retired = _retire_unreachable(fn, blocks)
    return fn, cuts, retired, moves


def apply_late_pass(name, functions, dominator_cache, fragments, opcode_tables, widening_target, spill_liveness, *,
                    symbols=(), devector_hoist=False):
    result = dict(functions)
    attempts = Counter()
    decisions = []
    labels = _label_generator(functions, symbols)
    for owner, fn in functions.items():
        blocks = {b.label: b for b in fn.blocks}
        accepted, selected, dominators = set(), [], []
        for row, loop, parents in _scheduled_checks(name, owner, fn, dominator_cache.get(owner), accepted):
            attempts[row] += 1
            if row[-1] != 'inspect_children':
                continue
            classes, flags, memory_indices, aliases, opcodes, descriptors = opcode_tables()
            pair = _pair(name, loop, blocks, classes)
            if pair is None:
                continue
            source, partner = pair
            common = _common_dominator(source.label, partner.label, parents)
            decisions.append(dict(owner=owner, header=loop.blocks[0], vector=source.label, sibling=partner.label,
                                  common_dominator=common, vector_samples=source.count, sibling_samples=partner.count))
            if common is None:
                continue
            if name == DEVECTOR:
                accepted.add(loop.blocks[0])
                dominators.append(common)
                selected.append(loop)
            elif common not in (source.label, partner.label):
                vector_ops = (i.opcode for i in source.code if classes[i.opcode].vector)
                if any(op in PUSH_OPCODES or (op in memory_indices and flags[op] & (1 << 20)) for op in vector_ops):
                    fn, edits = widen_loop(fn, loop, source, common, parents, widening_target())
                    decisions[-1]['widening'] = edits
                    if edits['completed']:
                        accepted.add(loop.blocks[0])
                    result[owner] = fn
                    blocks = {b.label: b for b in fn.blocks}
        if dominators:
            result[owner], cuts, retired, moves = _prune(fn, selected, dominators, fragments[owner], flags, aliases, labels)
            if moves:
                decisions.append(dict(owner=owner, zero_motion=moves))
            if cuts:
                dominator_cache.pop(owner, None)
                decisions.append(dict(owner=owner, cut_edges=cuts, retired_blocks=retired))
                result[owner], merges = merge_pruned_blocks(result[owner])
                if merges:
                    decisions.append(dict(owner=owner, merged_blocks=merges))
                result[owner], removed = _cleanup_pruned(result[owner], opcodes, descriptors, flags, aliases)
                if removed:
                    decisions.append(dict(owner=owner, removed_instructions=removed))
                loops = selected_loop_bodies(result[owner], dominators)
                result[owner], spills = remove_loop_spills(result[owner], loops, spill_liveness)
                if spills:
                    decisions.append(dict(owner=owner, spill_attempts=spills))
                if devector_hoist:
                    result[owner], plan = hoist_loop_spills(result[owner], loops, flags)
                    decisions.append(dict(owner=owner, spill_hoist=plan))
    return result, attempts, decisions
