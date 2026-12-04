"""Select lifted functions with an incomplete control-flow leaf."""

from .control_flow import EdgeKind
from .inline_module import is_tail_call


PSEUDO = 1 << 3
RETURN_OR_CALL = (1 << 5) | (1 << 7)


def incomplete_leaf(function, flags):
    """Return the first owned block queued by the optional incomplete-function filter."""
    if not 1 <= function.state <= 4:
        return None
    predecessors, landing_pads = set(), set(function.anchors)
    for block in function.blocks:
        for edge in block.successors:
            destinations = landing_pads if edge.kind == EdgeKind.EXCEPTION else predecessors
            destinations.add(edge.target)
    for block in function.blocks:
        if block.label not in predecessors or block.successors or block.label in landing_pads:
            continue
        last = next((row for row in reversed(block.code) if not flags[row.opcode] & PSEUDO), None)
        if last is not None and not (flags[last.opcode] & RETURN_OR_CALL or is_tail_call(last)):
            return block.label
    return None
