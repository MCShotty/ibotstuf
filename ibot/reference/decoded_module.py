"""Instructions, control flow and physical block order shared by the offline passes."""

from collections.abc import Mapping
from dataclasses import dataclass, field, replace

from .control_flow import Block, Edge, Graph, normalize
from .guarded_block_layout import JCC, JMP, fix_guarded_branches
from .x86_shortening import Instruction


X86_NOPS = frozenset(("NOOP", "NOOPL", "NOOPLr", "NOOPQ", "NOOPQr", "NOOPW", "NOOPWr"))


@dataclass(frozen=True, slots=True)
class DecodedBlock:
    label: int
    code: tuple[Instruction, ...]
    count: int
    successors: tuple[Edge, ...] = ()
    dynamic_branch: bool = False
    exception_state: int = -2  # Intel's initial signed block state at +0xb4.


@dataclass(frozen=True, slots=True)
class DecodedFunction:
    entry: int
    blocks: tuple[DecodedBlock, ...]
    layout: tuple[int, ...]
    count: int
    anchors: frozenset[int] = frozenset()
    preserve_nops: bool = False
    eligible: bool = True
    profile_quality: float = field(default=1.0, repr=False)
    translatable: bool = field(default=True, repr=False)
    state: int = field(default=2, repr=False)
    excluded: bool = field(default=False, repr=False)
    # Callee-only exclusions include secondary entries and owned jump tables.
    inline_candidate_allowed: bool = field(default=True, repr=False)

    def __post_init__(self):
        owned = {b.label for b in self.blocks}
        if self.entry not in owned or len(owned) != len(self.blocks) or not self.anchors <= owned:
            raise ValueError("Invalid block or entry label")
        if set(self.layout) != owned or len(self.layout) != len(owned):
            raise ValueError("Layout must contain each owned block exactly once")

    def control_flow(self) -> Graph:
        # The native worker scans the owned vector at +0x3e0. Layout is compacted separately.
        blocks = tuple(Block(b.label, tuple(i.opcode for i in b.code), b.successors, b.dynamic_branch) for b in self.blocks)
        return Graph(self.entry, blocks, self.anchors, self.preserve_nops)

    @property
    def has_optimizable_cfg(self) -> bool:
        return self.translatable and self.state == 2 and not self.excluded


def remove_decoded_nops(function: DecodedFunction) -> DecodedFunction:
    if function.preserve_nops:
        return function
    blocks = tuple(replace(b, code=tuple(i for i in b.code if i.opcode not in X86_NOPS))
                   if any(i.opcode in X86_NOPS for i in b.code) else b for b in function.blocks)
    return replace(function, blocks=blocks) if blocks != function.blocks else function


def normalize_decoded_function(function: DecodedFunction, symbols: Mapping[int, int] | None = None, *,
                               fragments: Mapping[int, int] | None = None) -> DecodedFunction:
    """Compact both block vectors and repair branches when an edge was redirected or merged."""
    if not function.has_optimizable_cfg:
        return function
    result = normalize(function.control_flow())
    surviving = {b.label: b.successors for b in result.graph.blocks}
    repair = bool(result.redirected_edges)
    blocks = []
    for block in function.blocks:
        if block.label not in surviving:
            continue
        edges = surviving[block.label]
        code = block.code
        if len(edges) < len(block.successors):
            # Both outcomes now reach the same destination. The conditional and
            # its optional trailing jump are replaced by the ordinary one-edge form.
            if code and code[-1].opcode in JMP:
                code = code[:-1]
            if code and code[-1].opcode in JCC:
                code = code[:-1]
            repair = True
        blocks.append(replace(block, code=code, successors=edges))
    compact = replace(function, blocks=tuple(blocks), layout=tuple(i for i in function.layout if i in surviving))
    return fix_guarded_branches(compact, symbols, fragments=fragments) if repair else compact
