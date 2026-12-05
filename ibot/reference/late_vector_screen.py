"""First loop checks made by Intel's de-vectorizer and re-vectorizer on a decoded CFG."""

from collections import Counter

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


def loop_checks(functions, dominators=None):
    """Predict both schedules, including a loop getter that reuses an earlier dominator tree."""
    attempts = {DEVECTOR: Counter(), REVECTOR: Counter()}
    for owner, fn in functions.items():
        counts = {block.label: block.count for block in fn.blocks}
        analysis = analyze_natural_loops(fn.control_flow(), counts, fn.count, fn.profile_quality,
                                         dominator_parents=None if dominators is None else dominators.get(owner))
        membership = dict(analysis.membership)
        by_header = {}

        def visit(loop):
            by_header[loop.blocks[0]] = loop
            for child in loop.children:
                visit(child)

        for root in analysis.roots:
            visit(root)
        physical = {block: i for i, block in enumerate(fn.layout)}
        shapes = {header: (owner, physical[header], len(loop.blocks), len(loop.children),
                           loop_peak(counts[label] for label in loop.blocks)) for header, loop in by_header.items()}
        # The de-vectorizer retries a rejected loop from each nonempty owned member block.
        from_blocks = () if fn.excluded else (membership[b.label] for b in fn.blocks if b.code and b.label in membership)
        for name, headers, limit in ((DEVECTOR, from_blocks, 40), (REVECTOR, by_header, 11)):
            for header in headers:
                shape = shapes[header]
                _, _, length, children, peak = shape
                if length > limit:
                    reason = 'block_limit'
                elif peak < 30_000:
                    reason = 'sample_threshold'
                elif children != 2:
                    reason = 'child_count'
                else:
                    reason = 'inspect_children'
                attempts[name][(*shape, reason)] += 1
    return attempts
