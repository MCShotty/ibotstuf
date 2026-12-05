"""Install guarded non-temporal stores in the shared decoded control-flow graph."""

from dataclasses import replace
from typing import NamedTuple

from .control_flow import UNKNOWN_COUNT, Edge, EdgeKind
from .decoded_call_promotion import REGISTER
from .decoded_module import DecodedFunction
from .guarded_block_layout import SYMBOL, fix_guarded_branches
from .inline_module import _label_generator
from .ntstore import NTSTORE_COUNT_THRESHOLD, select_ntstore_loops
from .x86_shortening import IMMEDIATE, Instruction


LOOP_ALIGNMENT = 16


class NtStoreRewrite(NamedTuple):
    rva: int
    preheader: int
    header: int
    fallback: int
    register: int
    stores: int


class DecodedNtStores(NamedTuple):
    functions: dict[int, DecodedFunction]
    attempted: tuple[tuple[int, int], ...]
    rewrites: tuple[NtStoreRewrite, ...]


def _scaled(samples, fraction):
    return int(float(UNKNOWN_COUNT if samples is None else samples) * fraction)


def _install(function, plan, body, preheader, label, fragments):
    fallback_edges = tuple(replace(edge, target=label, samples=_scaled(edge.samples, 0.1), misses=0)
                           if edge.target == body.label else replace(edge, misses=0) for edge in body.successors)
    fallback = replace(body, label=label, count=_scaled(body.count, 0.1), successors=fallback_edges)
    replacements = dict(plan.rewrites)
    streaming = replace(body, code=tuple(row._replace(opcode=replacements[i]) if i in replacements else row
                                         for i, row in enumerate(body.code)))

    # The native worker reads the first outgoing count and appends the fallback edge.
    first_count = preheader.successors[0].samples
    edges = list(preheader.successors)
    hot_index = next(i for i, edge in enumerate(edges) if edge.target == body.label)
    edges[hot_index] = replace(edges[hot_index], samples=_scaled(first_count, 0.9), misses=0)
    if len(edges) == 1:
        edges[0] = replace(edges[0], kind=EdgeKind.TAKEN)
    fallback_kind = EdgeKind.FALLTHROUGH if len(edges) == 1 else EdgeKind.JUMP
    edges.append(Edge(label, fallback_kind, _scaled(first_count, 0.1), 0))
    selector = (Instruction('TEST64ri32', 0, 0, ((REGISTER, plan.register), (IMMEDIATE, 31))),
                Instruction('JCC_1', 0, 0, ((SYMBOL, label), (IMMEDIATE, 4))))
    guard = replace(preheader, code=(*preheader.code, *selector), successors=tuple(edges))

    owned = function.blocks.index(body)
    blocks = (*function.blocks[:owned], streaming, fallback, *function.blocks[owned + 1:])
    blocks = tuple(guard if block.label == preheader.label else block for block in blocks)
    physical = function.layout.index(body.label) + 1
    layout = (*function.layout[:physical], label, *function.layout[physical:])
    fragments[label] = fragments[body.label]
    return fix_guarded_branches(replace(function, blocks=blocks, layout=layout), fragments=fragments)


def apply_decoded_ntstore(functions, opcodes, flags, *, threshold=NTSTORE_COUNT_THRESHOLD, symbols=(),
                          block_fragments=None, predecessor_order=None, dominator_cache=None):
    """Discover and rewrite the original pass's one-block loops in function order.

    Optional predecessor vectors are keyed by function address and block label.
    Decoded PE graphs derive this order from owned blocks and their outgoing edges.
    """
    result, attempted, rewrites = dict(functions), [], []
    new_label = _label_generator(functions, symbols)
    for rva, function in sorted(functions.items()):
        plan = select_ntstore_loops(function, opcodes, flags, threshold)
        if dominator_cache is not None:
            dominator_cache[rva] = dict(plan.analysis.dominators)
        attempted.extend((rva, header) for header in plan.attempted)
        if not plan.selected:
            continue
        blocks = {block.label: block for block in function.blocks}
        incoming = {label: [] for label in blocks}
        for block in function.blocks:
            for edge in block.successors:
                incoming[edge.target].append(block.label)
        if predecessor_order is not None:
            incoming.update((label, list(sources)) for label, sources in predecessor_order.get(rva, {}).items())
        fragments = dict.fromkeys(function.layout, 0)
        if block_fragments is not None:
            fragments.update(block_fragments[rva])
        for loop in plan.selected:
            body = blocks[loop.header]
            source = next((label for label in reversed(incoming[body.label]) if label != body.label), None)
            if source is None:
                # The native worker assumes the loop has an external predecessor.
                continue
            preheader = blocks[source]
            fallback = new_label()
            function = _install(function, loop, body, preheader, fallback, fragments)
            blocks = {block.label: block for block in function.blocks}
            for edge in body.successors:
                if edge.target != body.label:
                    incoming[edge.target].append(fallback)
            rewrites.append(NtStoreRewrite(rva, preheader.label, body.label, fallback, loop.register, len(loop.rewrites)))
        result[rva] = function
    return DecodedNtStores(result, tuple(attempted), tuple(rewrites))
