"""Place decoded, single-fragment functions using the current direct-call graph."""

from collections.abc import Callable, Collection, Mapping, Sequence
from typing import NamedTuple

from .control_flow import UNKNOWN_COUNT
from .decoded_block_layout import place_profiled_blocks, repair_fallthroughs
from .decoded_module import DecodedFunction
from .function_order import (
    CallGraph, CallSample, FunctionCluster, FunctionEmissionOrder, FunctionNode, FunctionPlacement, ProfiledFunction,
    assign_function_indices, function_emission_order, hfsort_layout, normalize_call_graph,
)
from .inline_module import DirectTarget, DispatchedInlining, direct_call_target, dispatch_decoded_inlining
from .inline_traversal import InlineInstruction
from .pass_dispatch import DEFAULT_SETTINGS, PassSite
from .promotion import CallProfileEntry
from .x86_shortening import Instruction


class DecodedOrder(NamedTuple):
    node_addresses: tuple[int, ...]
    graph: CallGraph
    clusters: tuple[FunctionCluster, ...]
    placement: FunctionPlacement
    emission: FunctionEmissionOrder


def order_decoded_functions(
    functions: Mapping[int, DecodedFunction], symbols: Mapping[int, DirectTarget],
    describe: Callable[[Instruction], InlineInstruction], *, graph_members: Collection[int] | None = None,
    indirect_profiles: Callable[[Instruction], Sequence[CallProfileEntry]] | None = None,
) -> DecodedOrder:
    """Apply default HFSort to single-fragment functions with current, quality-one profiles.

    Graph membership describes the decoded state accepted by Intel's graph
    predicate. Functions without an entry count are omitted from the graph.
    A direct call uses its block count. Each symbolic target still attached to
    an indirect call uses its own sample count. An unknown count contributes one.
    """
    members = functions.keys() if graph_members is None else graph_members
    admitted = {a for a in members if a in functions and functions[a].count != UNKNOWN_COUNT}
    ordinals, sizes, calls = {}, {}, []

    def node(address):
        return ordinals.setdefault(address, len(ordinals))

    for address in sorted(admitted):
        caller = node(address)
        function = functions[address]
        by_label = {b.label: b for b in function.blocks}
        offset = 0
        for label in function.layout:
            block = by_label[label]
            for row in block.code:
                target = direct_call_target(row, symbols)
                if target is not None:
                    targets = ((target, block.count),)
                elif indirect_profiles is not None and row.opcode in ("CALL64r", "CALL64m"):
                    targets = ((symbols[entry.symbol], entry.count) for entry in indirect_profiles(row)
                               if entry.symbol and entry.symbol in symbols)
                else:
                    targets = ()
                for destination, count in targets:
                    if destination.function in admitted and destination.function != address:
                        calls.append(CallSample(caller, node(destination.function), 1 if count == UNKNOWN_COUNT else count, offset))
                info = describe(row)
                if not info.pseudo:
                    offset += info.size
        sizes[address] = offset
    addresses = tuple(ordinals)
    nodes = tuple(FunctionNode(sizes[a], functions[a].count) for a in addresses)
    graph = normalize_call_graph(nodes, calls)
    clusters = hfsort_layout(graph).clusters
    profiles = tuple(ProfiledFunction(a, None, f.count, f.profile_quality) for a, f in functions.items())
    placement = assign_function_indices(graph, clusters, addresses, profiles)
    return DecodedOrder(addresses, graph, clusters, placement, function_emission_order(placement.indices, ()))


class OrderedInlining(NamedTuple):
    module: DispatchedInlining
    ordering: DecodedOrder | None
    emit_order: tuple[int, ...]


def dispatch_ordered_inlining(
    functions: Mapping[int, DecodedFunction], symbols: Mapping[int, DirectTarget],
    describe: Callable[[Instruction], InlineInstruction], settings: Mapping[str, int] = DEFAULT_SETTINGS, *,
    top_down: bool = False, cascade: bool = True, graph_members: Collection[int] | None = None,
    block_symbols: Mapping[int, Mapping[int, int]] | None = None,
    on_pass: Callable[[PassSite, Mapping[int, DecodedFunction]], None] | None = None,
) -> OrderedInlining:
    """Build placement at ReorderFunctions. Supply block symbols to run block ordering and fallthrough repair."""
    ordering = None
    workers = {}
    if block_symbols is not None:
        workers["ReorderBasicBlocks"] = lambda fs: {a: place_profiled_blocks(f, describe) for a, f in fs.items()}
        workers["FixupBranches"] = lambda fs: {a: repair_fallthroughs(f, block_symbols[a]) for a, f in fs.items()}

    def visit(site, current):
        nonlocal ordering
        if site.name == "ReorderFunctions":
            ordering = order_decoded_functions(current, symbols, describe, graph_members=graph_members)
        if on_pass is not None:
            on_pass(site, current)

    result = dispatch_decoded_inlining(functions, symbols, describe, settings, top_down=top_down,
                                       cascade=cascade, on_pass=visit, additional_workers=workers, block_symbols=block_symbols)
    return OrderedInlining(result, ordering, ordering.emission.emitted if ordering is not None else tuple(sorted(functions)))
