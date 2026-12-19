"""Place decoded functions using their current call graph and profile-selected fragments."""

from collections.abc import Callable, Collection, Mapping, Sequence
from typing import NamedTuple

from .control_flow import UNKNOWN_COUNT
from .decoded_block_layout import place_profiled_blocks, repair_fallthroughs
from .decoded_module import DecodedFunction
from .function_order import (
    CallGraph, CallSample, FunctionCluster, FunctionEmissionOrder, FunctionNode, FunctionPlacement, ProfiledFunction,
    assign_function_indices, function_emission_order, hfsort_layout, measure_call_graph_block, normalize_call_graph,
)
from .inline_module import DirectTarget, DispatchedInlining, direct_call_target, dispatch_decoded_inlining, has_indirect_call_targets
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


class DecodedCallGraphInputs(NamedTuple):
    node_addresses: tuple[int, ...]
    nodes: tuple[FunctionNode, ...]
    calls: tuple[CallSample, ...]


def decoded_call_graph_inputs(
    functions: Mapping[int, DecodedFunction], symbols: Mapping[int, DirectTarget],
    describe: Callable[[Instruction], InlineInstruction], *, graph_members: Collection[int] | None = None,
    indirect_profiles: Callable[[Instruction], Sequence[CallProfileEntry]] | None = None,
    block_fragments: Mapping[int, Mapping[int, int]] | None = None,
) -> DecodedCallGraphInputs:
    """Collect the functions and individual call weights and offsets used by default HFSort.

    Graph membership describes the decoded state accepted by Intel's graph
    predicate. Functions without an entry count are omitted from the graph.
    A direct call or tagged tail jump uses its block count. Each symbolic target still attached to
    an indirect call, including a tagged register tail jump, uses its own sample
    count. An unknown count contributes one.
    For a split function the default node size counts sampled block bytes
    while the call walk visits only the primary fragment.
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
        tags = block_fragments.get(address) if block_fragments is not None else None
        split = tags is not None and len({tags[label] for label in function.layout}) >= 2
        offset, size = 0, 0
        for label in function.layout:
            block = by_label[label]
            fragment = 0 if tags is None else tags[label]
            measured = measure_call_graph_block(fragment, block.count, use_hot_size=True, has_multiple_fragments=split,
                                                use_split_hot_size=False)
            if fragment:
                if measured:
                    size += sum(info.size for info in map(describe, block.code) if not info.pseudo)
                continue
            for row in block.code:
                target = direct_call_target(row, symbols, include_tail_calls=True)
                if target is not None:
                    targets = ((target, block.count),)
                elif indirect_profiles is not None and has_indirect_call_targets(row):
                    targets = ((symbols[entry.symbol], entry.count) for entry in indirect_profiles(row)
                               if entry.symbol and entry.symbol in symbols)
                else:
                    targets = ()
                for destination, count in targets:
                    if destination.function in admitted and destination.function != address:
                        calls.append(CallSample(caller, node(destination.function), 1 if count == UNKNOWN_COUNT else count, offset))
                if measured:
                    info = describe(row)
                    if not info.pseudo:
                        offset += info.size
                        size += info.size
        sizes[address] = size
    addresses = tuple(ordinals)
    nodes = tuple(FunctionNode(sizes[a], functions[a].count) for a in addresses)
    return DecodedCallGraphInputs(addresses, nodes, tuple(calls))


def order_decoded_functions(
    functions: Mapping[int, DecodedFunction], symbols: Mapping[int, DirectTarget],
    describe: Callable[[Instruction], InlineInstruction], *, graph_members: Collection[int] | None = None,
    indirect_profiles: Callable[[Instruction], Sequence[CallProfileEntry]] | None = None,
    block_fragments: Mapping[int, Mapping[int, int]] | None = None,
    excluded_from_output: Collection[int] = (),
) -> DecodedOrder:
    """Assign HFSort indices and apply the writer's output exclusions."""
    addresses, nodes, calls = decoded_call_graph_inputs(
        functions, symbols, describe, graph_members=graph_members, indirect_profiles=indirect_profiles,
        block_fragments=block_fragments,
    )
    graph = normalize_call_graph(nodes, calls)
    clusters = hfsort_layout(graph).clusters
    profiles = tuple(ProfiledFunction(a, None, f.count, f.profile_quality) for a, f in functions.items())
    placement = assign_function_indices(graph, clusters, addresses, profiles)
    emission = function_emission_order(placement.indices, excluded_from_output)
    return DecodedOrder(addresses, graph, clusters, placement, emission)


class OrderedInlining(NamedTuple):
    module: DispatchedInlining
    ordering: DecodedOrder | None
    emit_order: tuple[int, ...]


def dispatch_ordered_inlining(
    functions: Mapping[int, DecodedFunction], symbols: Mapping[int, DirectTarget],
    describe: Callable[[Instruction], InlineInstruction], settings: Mapping[str, int] = DEFAULT_SETTINGS, *,
    top_down: bool = False, cascade: bool = True, graph_members: Collection[int] | None = None,
    block_symbols: Mapping[int, Mapping[int, int]] | None = None,
    excluded_from_output: Collection[int] = (),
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
            ordering = order_decoded_functions(current, symbols, describe, graph_members=graph_members,
                                               excluded_from_output=excluded_from_output)
        if on_pass is not None:
            on_pass(site, current)

    result = dispatch_decoded_inlining(functions, symbols, describe, settings, top_down=top_down,
                                       cascade=cascade, on_pass=visit, additional_workers=workers, block_symbols=block_symbols)
    emission = (ordering.emission if ordering is not None else
                function_emission_order(dict.fromkeys(functions), excluded_from_output, reorder=False))
    return OrderedInlining(result, ordering, emission.emitted)
