"""Schedule Intel's late vector passes and specialize paired loops from their decoded profile."""

from collections import Counter
from dataclasses import replace

from .control_flow import EdgeKind, UNKNOWN_COUNT
from .decoded_region_rewrite import reachable_labels
from .devectorization import deferred_zero_indices, dominator_cold_edge_index, one_sided_branch_index
from .guarded_block_layout import JCC, JMP, fix_guarded_branches
from .inline_traversal import PUSH_OPCODES
from .late_vector_widening import widen_loop
from .loop_analysis import analyze_natural_loops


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


def _prune(fn, dominators, fragments, flags, aliases):
    blocks = {b.label: b for b in fn.blocks}
    for block in fn.blocks:
        if len(block.successors) == 2:
            conditional, counts = _branch_profile(block, flags)
            if (one_sided_branch_index(block.count, conditional, counts) is not None
                    and deferred_zero_indices(block.code, aliases)):
                raise NotImplementedError('A selected de-vector loop requires zero-definition motion')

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
        return fn, [], []
    reachable = reachable_labels(fn, blocks)
    retired = [label for label in fn.layout if label not in reachable]
    fn = replace(fn, blocks=tuple(b for b in blocks.values() if b.label in reachable),
                 layout=tuple(label for label in fn.layout if label in reachable))
    return fix_guarded_branches(fn, fragments=fragments), cuts, retired


def apply_late_pass(name, functions, dominator_cache, fragments, opcode_tables, widening_target):
    result = dict(functions)
    attempts = Counter()
    decisions = []
    for owner, fn in functions.items():
        blocks = {b.label: b for b in fn.blocks}
        accepted, dominators = set(), []
        for row, loop, parents in _scheduled_checks(name, owner, fn, dominator_cache.get(owner), accepted):
            attempts[row] += 1
            if row[-1] != 'inspect_children':
                continue
            classes, flags, memory_indices, aliases = opcode_tables()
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
            result[owner], cuts, retired = _prune(fn, dominators, fragments[owner], flags, aliases)
            if cuts:
                dominator_cache.pop(owner, None)
                decisions.append(dict(owner=owner, cut_edges=cuts, retired_blocks=retired))
    return result, attempts, decisions
