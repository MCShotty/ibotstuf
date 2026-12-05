"""Select profiled natural loops for the false-dependency instruction scan."""

from typing import NamedTuple

from .decoded_module import DecodedFunction
from .false_dependencies import DEFAULT_OPTIONS, FalseDependencyOptions, false_dependency_profile_eligible
from .loop_analysis import LoopAnalysis, NaturalLoop, analyze_natural_loops


class DependencyLoops(NamedTuple):
    analysis: LoopAnalysis
    candidates: tuple[NaturalLoop, ...]


def decoded_dependency_loops(function: DecodedFunction, options: FalseDependencyOptions = DEFAULT_OPTIONS,
                             *, dominator_parents=None) -> DependencyLoops:
    counts = {block.label: block.count for block in function.blocks}
    analysis = analyze_natural_loops(function.control_flow(), counts, function.count, function.profile_quality,
                                     dominator_parents=dominator_parents)
    candidates = []

    def visit(loop):
        for child in loop.children:
            visit(child)
        child_header_counts = (counts[child.blocks[0]] for child in loop.children)
        if false_dependency_profile_eligible(loop.counts[0], child_header_counts, options):
            candidates.append(loop)

    for root in analysis.roots:
        visit(root)
    return DependencyLoops(analysis, tuple(candidates))
