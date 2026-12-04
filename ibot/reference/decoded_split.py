"""Size ordinary x86-64 fragments and select Intel's default cold split on decoded blocks."""

from collections.abc import Callable, Collection, Mapping, Sequence
from itertools import groupby
from typing import NamedTuple

from .decoded_module import DecodedFunction
from .function_splitting import (
    cold_split_fragments, cold_split_profile_eligible, cold_split_size_improves, fragment_emission_offsets,
)
from .guarded_block_layout import JCC, JMP, SYMBOL, fix_guarded_branches
from .x86_relaxation import fixup_needs_relaxation
from .x86_shortening import Instruction


class SplitBranch(NamedTuple):
    source: int
    target: int
    offset: int
    condition: int | None
    width: int


class FragmentMeasurement(NamedTuple):
    hot: int
    cold: int
    ranges: tuple[tuple[int, int], ...]
    branches: tuple[SplitBranch, ...]


class DecodedSplit(NamedTuple):
    fragments: tuple[int, ...]
    measurements: tuple[FragmentMeasurement, ...]
    retained: bool


class SplitPassResult(NamedTuple):
    function: DecodedFunction
    plan: DecodedSplit
    measured_fragments: tuple[tuple[int, ...], ...]


class _Branch(NamedTuple):
    target: int
    condition: int | None
    near: bool

    def size(self, near):
        return 5 + int(self.condition is not None) if near else 2


def measure_decoded_fragments(
    function: DecodedFunction, fragments: Sequence[int], fixed_size: Callable[[Instruction], int], *,
    symbols: Mapping[int, int] | None = None, block_alignments: Mapping[int, tuple[int, int]] | None = None,
) -> FragmentMeasurement:
    """Measure repaired code with separate section origins and assembler branch relaxation.

    Fragment numbers follow physical layout. Fixed sizes include direct calls
    and are zero for non-emitting pseudo instructions. Optional alignments hold
    each block's boundary and maximum padding. Branch offsets are section local.
    An external branch keeps its symbol as its target and needs a rel32 relocation.
    """
    by_label = dict(zip(function.layout, fragments, strict=True))
    repaired = fix_guarded_branches(function, symbols, fragments=by_label)
    return _measure_repaired_fragments(repaired, fragments, fixed_size, symbols, block_alignments)


def _measure_repaired_fragments(function, fragments, fixed_size, symbols, block_alignments):
    layout = function.layout
    blocks = {b.label: b for b in function.blocks}
    positions = {(symbols.get(label, label) if symbols is not None else label): i for i, label in enumerate(layout)}
    groups = [tuple(items) for _, items in groupby(range(len(layout)), key=fragments.__getitem__)]
    if tuple(fragments[g[0]] for g in groups) != tuple(range(len(groups))):
        raise ValueError("Expected compact fragment numbers in physical order")
    fixed, branches, alignments = [], [], []
    for label in layout:
        prefix = 0
        outgoing = []
        for row in blocks[label].code:
            if row.opcode in JCC or row.opcode in JMP:
                kind, target = row.operands[0]
                if kind != SYMBOL:
                    raise ValueError("Expected a symbol for a decoded branch")
                condition = row.operands[1][1] if row.opcode in JCC else None
                outgoing.append(_Branch(target, condition, row.opcode.endswith("_4")))
            else:
                size = fixed_size(row)
                if size and outgoing:
                    raise ValueError("A local branch must terminate its block")
                prefix += size
        fixed.append(prefix)
        branches.append(outgoing)
        alignments.append(block_alignments.get(label, (1, 0)) if block_alignments is not None else (1, 0))

    near = [[b.near or b.target not in positions or fragments[positions[b.target]] != fragments[i]
             for b in row] for i, row in enumerate(branches)]
    while True:
        body_sizes = [prefix + sum(b.size(form) for b, form in zip(row, forms, strict=True))
                      for prefix, row, forms in zip(fixed, branches, near, strict=True)]
        lengths, ranges = [], []
        for group in groups:
            length, starts = fragment_emission_offsets([(body_sizes[i], *alignments[i]) for i in group],
                                                       align=block_alignments is not None)
            lengths.append(length)
            ranges.extend(zip(starts, (*starts[1:], length), strict=True))
        changed = False
        measured = []
        for i, row in enumerate(branches):
            offset = ranges[i][0] + fixed[i]
            for j, branch in enumerate(row):
                form = near[i][j]
                end = offset + branch.size(form)
                position = positions.get(branch.target)
                if not form and position is not None and fixup_needs_relaxation(ranges[position][0] - end, True):
                    near[i][j] = True
                    changed = True
                target = branch.target if position is None else layout[position]
                measured.append(SplitBranch(layout[i], target, offset, branch.condition, 4 if form else 1))
                offset = end
        if not changed:
            return FragmentMeasurement(lengths[0], sum(lengths[1:]), tuple(ranges), tuple(measured))


def apply_decoded_split(
    function: DecodedFunction, fixed_size: Callable[[Instruction], int], *, splittable: Collection[int],
    existing: Sequence[int] | None = None, symbols: Mapping[int, int] | None = None,
    block_alignments: Mapping[int, tuple[int, int]] | None = None, alignment: int = 2, threshold: int = 0,
) -> SplitPassResult:
    """Run the default Windows split worker on a function selected by the dispatcher."""
    by_label = {b.label: b.count for b in function.blocks}
    counts = tuple(by_label[label] for label in function.layout)
    previous = (0,) * len(counts) if existing is None else tuple(existing)
    if not cold_split_profile_eligible(function.count, function.profile_quality, counts):
        return SplitPassResult(function, DecodedSplit(previous, (), False), ())

    def measure(source, tags):
        placement = dict(zip(source.layout, tags, strict=True))
        repaired = fix_guarded_branches(source, symbols, fragments=placement)
        return repaired, _measure_repaired_fragments(repaired, tags, fixed_size, symbols, block_alignments)

    repaired, original = measure(function, previous)
    movable = tuple(label in splittable for label in function.layout)
    proposed = cold_split_fragments(counts, movable, previous)
    if proposed == previous:
        return SplitPassResult(repaired, DecodedSplit(previous, (original,), False), (previous,))
    repaired, trial = measure(repaired, proposed)
    retained = cold_split_size_improves(original.hot, trial.hot, alignment, threshold)
    final = proposed if retained else (0,) * len(counts)
    # A rollback resets the fragment table. The last measured branches survive
    # until the later FixupBranches pass.
    return SplitPassResult(repaired, DecodedSplit(final, (original, trial), retained), (previous, proposed))


def plan_decoded_split(
    function: DecodedFunction, fixed_size: Callable[[Instruction], int], *, splittable: Collection[int],
    existing: Sequence[int] | None = None, symbols: Mapping[int, int] | None = None,
    block_alignments: Mapping[int, tuple[int, int]] | None = None, alignment: int = 2, threshold: int = 0,
) -> DecodedSplit:
    """Return the measured sizes and final fragment assignment of the default split worker."""
    return apply_decoded_split(function, fixed_size, splittable=splittable, existing=existing, symbols=symbols,
                               block_alignments=block_alignments, alignment=alignment, threshold=threshold).plan
