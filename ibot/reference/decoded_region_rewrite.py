"""Install lowered branch-conversion regions on a decoded function."""

from collections.abc import Mapping
from dataclasses import replace
from typing import NamedTuple

from .control_flow import Edge, EdgeKind
from .decoded_call_promotion import annotation_value
from .decoded_module import DecodedBlock, DecodedFunction
from .mispredict import DEFAULT_OPTIONS, MispredictOptions, region_decision, rewrite_region_head
from .x86_shortening import Instruction


JUMP_TABLE_TAG = 3


class RegionRewrites(NamedTuple):
    function: DecodedFunction
    installed_heads: tuple[int, ...]
    regions_seen: int
    selected_function: bool


def rewrite_decoded_region_head(head: DecodedBlock, join: int, lowered: tuple[Instruction, ...],
                                terminal_branch: int | None) -> DecodedBlock:
    """Replace the head's terminal branch and make its join the sole destination."""
    rows, count, misses = rewrite_region_head(head.code, lowered, terminal_branch, head.count)
    return replace(head, code=rows, successors=(Edge(join, EdgeKind.JUMP, count, misses),), dynamic_branch=False)


def reachable_labels(function: DecodedFunction, blocks: Mapping[int, DecodedBlock]) -> set[int]:
    """Follow edges from the function entry and every independently reachable block."""
    pending = [function.entry, *function.anchors]
    for block in blocks.values():
        # Decoded indirect successors denote the local destinations of a bound jump table.
        if (any(edge.kind == EdgeKind.INDIRECT for edge in block.successors)
                or any(annotation_value(row, JUMP_TABLE_TAG) for row in block.code)):
            pending.append(block.label)
        for edge in block.successors:
            if edge.kind == EdgeKind.EXCEPTION:
                # Intel seeds both throwers with landing-pad lists and the landing pads.
                pending.extend((block.label, edge.target))

    reachable = set()
    while pending:
        label = pending.pop()
        if label not in reachable:
            reachable.add(label)
            pending.extend(edge.target for edge in blocks[label].successors)
    return reachable


def apply_region_rewrites(function: DecodedFunction, rewrites: Mapping[int, DecodedBlock], *,
                          regions_seen: int = 0, options: MispredictOptions = DEFAULT_OPTIONS) -> RegionRewrites:
    """Install regions planned from the original graph in owned block order, then retire dead blocks.

    The region counter is shared by successive functions. Selection triggers cleanup once per
    function, including in dry-run mode. Installed heads can themselves be retired during cleanup.
    """
    if not rewrites:
        return RegionRewrites(function, (), regions_seen, False)
    blocks = {block.label: block for block in function.blocks}
    if rewrites.keys() - blocks.keys():
        raise ValueError("Region head must be an owned block")

    installed = []
    selected = False
    for label in blocks:
        lowered = rewrites.get(label)
        if lowered is None:
            continue
        if lowered.label != label or any(edge.target not in blocks for edge in lowered.successors):
            raise ValueError("Region rewrite must preserve the head label and target owned blocks")
        decision = region_decision(True, regions_seen, options)
        regions_seen = decision.next_region
        selected |= decision.mark_function
        if decision.rewrite:
            blocks[label] = lowered
            installed.append(label)

    if selected:
        reachable = reachable_labels(function, blocks)
        if installed or len(reachable) != len(blocks):
            function = replace(function, blocks=tuple(block for label, block in blocks.items() if label in reachable),
                               layout=tuple(label for label in function.layout if label in reachable))
    return RegionRewrites(function, tuple(installed), regions_seen, selected)
