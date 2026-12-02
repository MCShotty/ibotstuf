"""Instructions, control flow and physical block order shared by the offline passes."""

from dataclasses import dataclass, replace

from .control_flow import Block, Edge, Graph, normalize
from .x86_shortening import Instruction


X86_NOPS = frozenset(("NOOP", "NOOPL", "NOOPLr", "NOOPQ", "NOOPQr", "NOOPW", "NOOPWr"))


@dataclass(frozen=True, slots=True)
class DecodedBlock:
    label: int
    code: tuple[Instruction, ...]
    count: int
    successors: tuple[Edge, ...] = ()
    dynamic_branch: bool = False


@dataclass(frozen=True, slots=True)
class DecodedFunction:
    entry: int
    blocks: tuple[DecodedBlock, ...]
    layout: tuple[int, ...]
    count: int
    anchors: frozenset[int] = frozenset()
    preserve_nops: bool = False
    eligible: bool = True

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


def remove_decoded_nops(function: DecodedFunction) -> DecodedFunction:
    if function.preserve_nops:
        return function
    blocks = tuple(replace(b, code=tuple(i for i in b.code if i.opcode not in X86_NOPS))
                   if any(i.opcode in X86_NOPS for i in b.code) else b for b in function.blocks)
    return replace(function, blocks=blocks) if blocks != function.blocks else function


def normalize_decoded_function(function: DecodedFunction) -> DecodedFunction:
    """Update logical edges and compact the owned and layout vectors independently."""
    graph = normalize(function.control_flow()).graph
    edges = {b.label: b.successors for b in graph.blocks}
    blocks = tuple(replace(b, successors=edges[b.label]) for b in function.blocks if b.label in edges)
    return replace(function, blocks=blocks, layout=tuple(i for i in function.layout if i in edges))
