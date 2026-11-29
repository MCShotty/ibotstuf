"""Offline call graph preparation and HFSort function clustering."""

from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
import math
from typing import NamedTuple, TypeVar

from .control_flow import UNKNOWN_COUNT


MIN_CALL_PROBABILITY = 0.1
MAX_CLUSTER_SIZE = 1 << 20
MAX_DENSITY_DEGRADATION = 8.0
_T = TypeVar("_T")


class FunctionNode(NamedTuple):
    size: int
    samples: int


class CallSample(NamedTuple):
    caller: int
    callee: int
    weight: float
    offset: float


class CallArc(NamedTuple):
    caller: int
    callee: int
    weight: float
    probability: float
    average_offset: float


class CallGraph(NamedTuple):
    nodes: tuple[FunctionNode, ...]
    arcs: tuple[CallArc, ...]
    predecessors: tuple[tuple[int, ...], ...]
    successors: tuple[tuple[int, ...], ...]


class CDSortInputs(NamedTuple):
    sizes: tuple[int, ...]
    counts: tuple[int, ...]
    calls: tuple[tuple[int, int, int], ...]
    offsets: tuple[int, ...]


def cdsort_inputs(graph: CallGraph) -> CDSortInputs:
    """Project the native call graph into integer vectors for cache-directed ordering."""
    arcs = {(arc.caller, arc.callee): arc for arc in graph.arcs}
    counts = tuple(max(node.samples, sum(int(arcs[source, dest].weight) for source in graph.predecessors[dest]) & UNKNOWN_COUNT)
                   for dest, node in enumerate(graph.nodes))
    ordered = tuple(arcs[source, dest] for source, targets in enumerate(graph.successors) for dest in targets)
    return CDSortInputs(tuple(node.size for node in graph.nodes), counts,
                        tuple((arc.caller, arc.callee, int(arc.weight)) for arc in ordered),
                        tuple(int(arc.average_offset) for arc in ordered))


def normalize_call_graph(nodes: Sequence[FunctionNode], calls: Iterable[CallSample]) -> CallGraph:
    """Aggregate calls by function pair and normalize their weight by callee samples."""
    if any(not 0 <= node.size <= 0xFFFFFFFF or not 0 <= node.samples <= UNKNOWN_COUNT for node in nodes):
        raise ValueError("call graph function size or sample count outside native range")
    predecessors, successors = ([[] for _ in nodes] for _ in range(2))
    weights: dict[tuple[int, int], tuple[float, float]] = {}
    for caller, callee, count, offset in calls:
        if not 0 <= caller < len(nodes) or not 0 <= callee < len(nodes):
            raise ValueError("call graph endpoint is outside the graph")
        if not math.isfinite(count) or count < 0 or not 0 <= offset <= nodes[caller].size:
            raise ValueError("call graph weight or offset outside native range")
        count, offset = float(count), float(offset)
        key = caller, callee
        if key in weights:
            weight, weighted_offset = weights[key]
            weights[key] = weight + count, weighted_offset + offset * count
        else:
            weights[key] = count, offset * count
            predecessors[callee].append(caller)
            successors[caller].append(callee)
    arcs = []
    for (caller, callee), (weight, weighted_offset) in weights.items():
        samples = nodes[callee].samples
        probability = weight / samples if samples else (math.inf if weight > 0 else math.nan)
        mean_offset = weighted_offset / weight if weight > 0 else weighted_offset
        arcs.append(CallArc(caller, callee, weight, probability, mean_offset))
    return CallGraph(tuple(nodes), tuple(arcs), tuple(map(tuple, predecessors)), tuple(map(tuple, successors)))


def measure_call_graph_block(fragment: int, count: int, *, use_hot_size: bool, has_multiple_fragments: bool,
                             use_split_hot_size: bool) -> bool:
    """Select encoded block bytes for call-graph sizes and callsite offsets."""
    if not use_hot_size or not has_multiple_fragments:
        return True
    if use_split_hot_size:
        return fragment == 0
    return count not in (0, UNKNOWN_COUNT)


def use_saved_function_calls(quality: float, has_saved_calls: bool, enabled: bool) -> bool:
    """Select the saved call records for an admitted function with stale profile data."""
    return enabled and has_saved_calls and quality != 1.0


def _median_partition(rows: list[_T], first: int, last: int, before: Callable[[_T, _T], bool]) -> tuple[int, int]:
    def median(a: int, b: int, c: int) -> None:
        if before(rows[b], rows[a]):
            rows[a], rows[b] = rows[b], rows[a]
        if before(rows[c], rows[b]):
            rows[b], rows[c] = rows[c], rows[b]
            if before(rows[b], rows[a]):
                rows[a], rows[b] = rows[b], rows[a]

    middle = (first + last) // 2
    if last - first > 41:
        step = (last - first) // 8
        median(first, first + step, first + 2 * step)
        median(middle - step, middle, middle + step)
        median(last - 1 - 2 * step, last - 1 - step, last - 1)
        median(first + step, middle, last - 1 - step)
    else:
        median(first, middle, last - 1)

    equal_first, equal_last = middle, middle + 1
    while equal_first > first:
        left, pivot = rows[equal_first - 1], rows[equal_first]
        if before(left, pivot) or before(pivot, left):
            break
        equal_first -= 1
    while equal_last < last:
        right, pivot = rows[equal_last], rows[equal_first]
        if before(right, pivot) or before(pivot, right):
            break
        equal_last += 1

    low, high = equal_first, equal_last
    while low > first or high < last:
        while high < last:
            right, pivot = rows[high], rows[equal_first]
            if not before(pivot, right):
                if before(right, pivot):
                    break
                rows[equal_last], rows[high] = rows[high], rows[equal_last]
                equal_last += 1
            high += 1
        while low > first:
            left, pivot = rows[low - 1], rows[equal_first]
            if not before(left, pivot):
                if before(pivot, left):
                    break
                equal_first -= 1
                rows[equal_first], rows[low - 1] = rows[low - 1], rows[equal_first]
            low -= 1
        if low == first and high == last:
            break
        if low == first:
            if equal_last != high:
                rows[equal_first], rows[equal_last] = rows[equal_last], rows[equal_first]
            equal_last += 1
            rows[equal_first], rows[high] = rows[high], rows[equal_first]
            equal_first += 1
            high += 1
        elif high == last:
            low -= 1
            equal_first -= 1
            rows[low], rows[equal_first] = rows[equal_first], rows[low]
            equal_last -= 1
            rows[equal_first], rows[equal_last] = rows[equal_last], rows[equal_first]
        else:
            low -= 1
            rows[low], rows[high] = rows[high], rows[low]
            high += 1
    return equal_first, equal_last


def _heap_sort(rows: list[_T], first: int, last: int, before: Callable[[_T, _T], bool]) -> None:
    def place(start: int, length: int, value: _T) -> None:
        hole = start
        while hole * 2 + 1 < length:
            child = hole * 2 + 1
            if child + 1 < length and not before(rows[first + child + 1], rows[first + child]):
                child += 1
            rows[first + hole] = rows[first + child]
            hole = child
        while hole > start:
            parent = (hole - 1) // 2
            if not before(rows[first + parent], value):
                break
            rows[first + hole] = rows[first + parent]
            hole = parent
        rows[first + hole] = value

    count = last - first
    for node in range(count // 2 - 1, -1, -1):
        place(node, count, rows[first + node])
    for tail in range(last - 1, first, -1):
        value, rows[tail] = rows[tail], rows[first]
        place(0, tail - first, value)


def _sort_hfsort_rows(rows: list[_T], before: Callable[[_T, _T], bool]) -> None:
    """Use the native sort's partitioning and its stable small-range path."""
    pending = [(0, len(rows), len(rows))]
    while pending:
        first, last, budget = pending.pop()
        if last - first <= 32:
            for index in range(first + 1, last):
                value = rows[index]
                target = index
                if before(value, rows[first]):
                    target = first
                else:
                    while target > first and before(value, rows[target - 1]):
                        target -= 1
                rows[target + 1:index + 1] = rows[target:index]
                rows[target] = value
        elif budget == 0:
            _heap_sort(rows, first, last, before)
        else:
            lower, upper = _median_partition(rows, first, last, before)
            budget = (budget >> 1) + (budget >> 2)
            pending.extend(((first, lower, budget), (upper, last, budget)))


class FunctionCluster(NamedTuple):
    functions: tuple[int, ...]
    samples: int
    size: int
    density: float
    frozen: bool


def cdsort_cluster(order: Sequence[int], inputs: CDSortInputs) -> FunctionCluster:
    """Wrap the solver's function permutation using the raised call counts."""
    sizes = sum(inputs.sizes[index] for index in order) & 0xFFFFFFFF
    samples = sum(inputs.counts[index] for index in order) & UNKNOWN_COUNT
    return FunctionCluster(tuple(order), samples, sizes, _density(samples, sizes), False)


class FunctionMerge(NamedTuple):
    caller: int
    callee: int
    caller_cluster: tuple[int, ...]
    callee_cluster: tuple[int, ...]


class HFSortLayout(NamedTuple):
    processing_order: tuple[int, ...]
    merges: tuple[FunctionMerge, ...]
    clusters: tuple[FunctionCluster, ...]


class RandomFunctionLayout(NamedTuple):
    initial_order: tuple[int, ...]
    selections: tuple[tuple[int, int, int], ...]
    state: int
    clusters: tuple[FunctionCluster, ...]


class PettisHansenSelection(NamedTuple):
    first: int
    second: int
    weight: float
    oriented: tuple[tuple[int, ...], tuple[int, ...]] | None


class PettisHansenLayout(NamedTuple):
    candidates: tuple[tuple[tuple[int, int, float], ...], ...]
    selections: tuple[PettisHansenSelection, ...]
    clusters: tuple[FunctionCluster, ...]


def _density(samples: int | float, size: int) -> float:
    return float(samples) / size if size else (math.inf if samples else math.nan)


@dataclass(slots=True)
class _FunctionCluster:
    functions: list[int]
    samples: int
    size: int
    frozen: bool

    @property
    def density(self) -> float:
        return _density(self.samples, self.size)


def random_function_clusters(graph: CallGraph, seed: int) -> RandomFunctionLayout:
    """Group sampled functions using the native size limit and CRT random draws."""
    clusters = [_FunctionCluster([index], node.samples, node.size, False)
                for index, node in enumerate(graph.nodes) if node.samples]
    _sort_hfsort_rows(clusters, lambda first, second: first.size < second.size)
    initial_order = tuple(cluster.functions[0] for cluster in clusters)
    state, first = seed & 0xFFFFFFFF, 0
    selections = []
    while first < len(clusters):
        cluster = clusters[first]
        end = first + 1
        while end < len(clusters) and ((cluster.size + clusters[end].size) & 0xFFFFFFFF) <= MAX_CLUSTER_SIZE:
            end += 1
        if end == first + 1:
            first += 1
            continue
        state = (state * 0x343FD + 0x269EC3) & 0xFFFFFFFF
        sample = (state >> 16) & 0x7FFF
        second = first + 1 + sample % (end - first - 1)
        selections.append((first, second, sample))
        absorbed = clusters.pop(second)
        cluster.functions.extend(absorbed.functions)
        cluster.samples = (cluster.samples + absorbed.samples) & UNKNOWN_COUNT
        cluster.size = (cluster.size + absorbed.size) & 0xFFFFFFFF
    output = tuple(FunctionCluster(tuple(cluster.functions), cluster.samples, cluster.size, cluster.density, cluster.frozen)
                   for cluster in clusters)
    return RandomFunctionLayout(initial_order, tuple(selections), state, output)


def _orient_function_clusters(first: list[int], second: list[int], weights: Mapping[tuple[int, int], float]) -> None:
    # A singleton can contribute to multiple endpoint pairs. Intel credits the first match only.
    pairs = ((first[0], second[0]), (first[0], second[-1]), (first[-1], second[0]), (first[-1], second[-1]))
    scores = []
    seen = set()
    for left, right in pairs:
        pair = min(left, right), max(left, right)
        scores.append(0.0 if pair in seen else weights.get(pair, 0.0))
        seen.add(pair)
    head_head, head_tail, tail_head, tail_tail = scores
    strongest = max(scores)
    if head_head == strongest:
        first.reverse()
    elif head_tail == strongest:
        first.reverse()
        second.reverse()
    elif tail_tail == strongest:
        second.reverse()


def pettis_hansen_layout(graph: CallGraph, traversal_orders: Iterable[Sequence[tuple[int, int]]]) -> PettisHansenLayout:
    """Cluster sampled functions using undirected counts and observed native hash traversal order."""
    clusters = {index: _FunctionCluster([index], node.samples, node.size, False)
                for index, node in enumerate(graph.nodes) if node.samples}
    weights: dict[tuple[int, int], float] = {}
    for arc in graph.arcs:
        first, second = sorted((arc.caller, arc.callee))
        if first in clusters and second in clusters and first != second and arc.weight != 0.0:
            pair = first, second
            weights[pair] = weights.get(pair, 0.0) + arc.weight
    candidates, selections = [], []
    pending = weights.copy()
    for order in traversal_orders:
        if len(order) != len(pending) or set(order) != pending.keys():
            raise ValueError("native hash traversal differs from the candidate keys")
        candidates.append(tuple((first, second, pending[first, second]) for first, second in order))
        first, second = max(order, key=pending.__getitem__)
        weight = pending.pop((first, second))
        cluster, absorbed = clusters[first], clusters[second]
        size = (cluster.size + absorbed.size) & 0xFFFFFFFF
        if size > MAX_CLUSTER_SIZE or cluster.frozen or absorbed.frozen:
            selections.append(PettisHansenSelection(first, second, weight, None))
            continue
        _orient_function_clusters(cluster.functions, absorbed.functions, weights)
        oriented = tuple(cluster.functions), tuple(absorbed.functions)
        selections.append(PettisHansenSelection(first, second, weight, oriented))
        cluster.functions.extend(absorbed.functions)
        cluster.samples = (cluster.samples + absorbed.samples) & UNKNOWN_COUNT
        cluster.size = size
        del clusters[second]
        for left, right in tuple(pending):
            if second == left or second == right:
                other = right if second == left else left
                pair = min(first, other), max(first, other)
                pending[pair] = pending.get(pair, 0.0) + pending.pop((left, right))
    if pending:
        raise ValueError("native hash traversals stopped before the candidate table emptied")
    remaining = list(clusters.values())
    _sort_hfsort_rows(remaining, lambda left, right: left.density > right.density)
    output = tuple(FunctionCluster(tuple(row.functions), row.samples, row.size, row.density, row.frozen) for row in remaining)
    return PettisHansenLayout(tuple(candidates), tuple(selections), output)


def hfsort_layout(graph: CallGraph) -> HFSortLayout:
    """Cluster sampled functions with their strongest predecessor."""
    clusters = [_FunctionCluster([index], node.samples, node.size, node.size == 0) if node.samples else None
                for index, node in enumerate(graph.nodes)]
    order = [index for index, node in enumerate(graph.nodes) if node.samples]

    def denser(left: int, right: int) -> bool:
        a, b = graph.nodes[left], graph.nodes[right]
        return (a.samples * b.size & UNKNOWN_COUNT) > (b.samples * a.size & UNKNOWN_COUNT)

    _sort_hfsort_rows(order, denser)
    probabilities = {(arc.caller, arc.callee): arc.probability for arc in graph.arcs}
    merges = []
    for callee in order:
        cluster = clusters[callee]
        assert cluster is not None
        if cluster.frozen or not graph.predecessors[callee]:
            continue
        caller = max(graph.predecessors[callee], key=lambda candidate: probabilities[candidate, callee])
        pred = clusters[caller]
        if probabilities[caller, callee] < MIN_CALL_PROBABILITY or pred is None or pred is cluster or pred.frozen:
            continue
        size = (pred.size + cluster.size) & 0xFFFFFFFF
        if size > MAX_CLUSTER_SIZE:
            continue
        combined_density = _density(float(pred.samples) + float(cluster.samples), size)
        if pred.density > combined_density * MAX_DENSITY_DEGRADATION:
            continue
        merges.append(FunctionMerge(caller, callee, tuple(pred.functions), tuple(cluster.functions)))
        for function in cluster.functions:
            clusters[function] = pred
        pred.functions.extend(cluster.functions)
        pred.samples = (pred.samples + cluster.samples) & UNKNOWN_COUNT
        pred.size = size

    remaining = [cluster for index in order if (cluster := clusters[index]) is not None and cluster.functions[0] == index]
    _sort_hfsort_rows(remaining, lambda left, right: left.density > right.density)
    return HFSortLayout(tuple(order), tuple(merges), tuple(
        FunctionCluster(tuple(cluster.functions), cluster.samples, cluster.size, cluster.density, cluster.frozen)
        for cluster in remaining
    ))


class ProfiledFunction(NamedTuple):
    address: int
    index: int | None
    count: int | None
    profile_quality: float


class FunctionPlacement(NamedTuple):
    indices: dict[int, int | None]
    offsets: tuple[int, ...]
    clustered_size: int
    next_index: int


def assign_function_indices(graph: CallGraph, clusters: Sequence[FunctionCluster], node_addresses: Sequence[int],
                            functions: Sequence[ProfiledFunction]) -> FunctionPlacement:
    """Assign cluster ranks, then append profiled functions in address order."""
    if len(node_addresses) != len(graph.nodes):
        raise ValueError("one function address is required per call graph node")
    indices = {function.address: function.index for function in functions}
    offsets = [0] * len(graph.nodes)
    index = offset = 0
    for cluster in clusters:
        for node in cluster.functions:
            address = node_addresses[node]
            if address not in indices:
                raise ValueError("call graph node is missing from the function map")
            indices[address] = index
            offsets[node] = offset
            index += 1
            offset = (offset + graph.nodes[node].size) & UNKNOWN_COUNT
    for function in sorted(functions, key=lambda entry: entry.address):
        if indices[function.address] is None and function.count not in (None, UNKNOWN_COUNT) and function.profile_quality == 1.0:
            indices[function.address] = index
            index += 1
    return FunctionPlacement(indices, tuple(offsets), offset, index)


def execution_count_placement(functions: Sequence[ProfiledFunction], deferred: Collection[int],
                              padded: Collection[int] = ()) -> tuple[
    tuple[int, ...], FunctionPlacement
]:
    """Rank padded functions before ordinary functions and keep deferred functions last."""
    def rank(function):
        count = function.count
        if function.address in deferred:
            return 1, 0, 0, 0, function.address
        unpadded = int(function.address not in padded)
        if count is None or count == UNKNOWN_COUNT:
            return 0, unpadded, 1, 0, function.address
        return 0, unpadded, 0, -count, function.address

    ordered = sorted(functions, key=rank)
    assigned = {}
    for function in ordered:
        if function.count not in (None, UNKNOWN_COUNT):
            assigned[function.address] = len(assigned)
    updated = tuple(function._replace(index=assigned.get(function.address, function.index)) for function in functions)
    placement = assign_function_indices(CallGraph((), (), (), ()), (), (), updated)
    return tuple(function.address for function in ordered), placement


def parse_function_padding(specifications: Iterable[bytes]) -> dict[bytes, int]:
    """Parse Intel's decimal padding values under their regex names."""
    parsed = {}
    for specification in specifications:
        pattern, separator, amount = specification.partition(b":")
        if not separator:
            continue
        amount = amount.lstrip(b" \t\r\n\v\f")
        negative = amount.startswith(b"-")
        if amount.startswith((b"-", b"+")):
            amount = amount[1:]
        digits = 0
        while digits < len(amount) and 48 <= amount[digits] <= 57:
            digits += 1
        if not digits:
            raise ValueError("missing padding amount")
        significant = amount[:digits].lstrip(b"0")
        if len(significant) > 20 or (value := int(significant or b"0")) > UNKNOWN_COUNT:
            raise OverflowError("padding amount exceeds uint64")
        parsed[pattern] = (-value if negative else value) & UNKNOWN_COUNT
    return parsed


def function_padding(options: Mapping[bytes, int], names: Sequence[bytes], matches: Callable[[bytes, bytes], bool]) -> int:
    """Return the first padding value whose anchored pattern matches any function name."""
    for pattern, amount in sorted(options.items()):
        expression = b"^" + pattern + b"$"
        if any(matches(expression, name) for name in names):
            return amount
    return 0


LTO_MARKERS = (b".__uniq.", b".lto_priv.", b".constprop.", b".llvm.")


def function_order_lines(stream: bytes) -> tuple[bytes, ...]:
    """Read newline-delimited names from the decoded input stream."""
    lines = stream.split(b"\n")
    if not lines[-1]:
        lines.pop()
    return tuple(lines)


def lto_common_name(name: bytes) -> bytes | None:
    """Keep the name through the first occurrence of the highest-priority LTO marker."""
    for marker in LTO_MARKERS:
        position = name.find(marker)
        if position >= 0:
            return name[:position + len(marker)]
    return None


class UserFunctionOrder(NamedTuple):
    candidates: tuple[tuple[int, ...], ...]
    assignments: tuple[tuple[int, int], ...]
    diagnostics: tuple[tuple[str, bytes], ...]
    placement: FunctionPlacement


def user_function_placement(functions: Sequence[ProfiledFunction], order: Sequence[bytes],
                            names: Mapping[int, Sequence[bytes]], symbols: Mapping[bytes, int],
                            resolved_functions: Mapping[int, int]) -> UserFunctionOrder:
    """Resolve exact names, numbered aliases and LTO variants, then apply the shared fallback."""
    lto_functions: dict[bytes, list[int]] = {}
    for address in sorted(names):
        for name in names[address]:
            common = lto_common_name(name)
            if common is not None:
                lto_functions.setdefault(common, []).append(address)

    indices = {row.address: row.index for row in functions}
    candidates, assignments, diagnostics = [], [], []
    for name in order:
        if name in symbols:
            addresses = [symbols[name]]
        else:
            addresses = []
            local_id = 1
            while (alias := name + b"/" + str(local_id).encode("ascii")) in symbols:
                addresses.append(symbols[alias])
                local_id += 1
            addresses.extend(lto_functions.get(lto_common_name(name), ()))
        candidates.append(tuple(addresses))
        if not addresses:
            diagnostics.append(("missing", name))
            continue
        for address in addresses:
            function = resolved_functions.get(address)
            if function is None:
                diagnostics.append(("missing", name))
                break
            if indices[function] is None:
                index = len(assignments)
                indices[function] = index
                assignments.append((function, index))
            else:
                diagnostics.append(("duplicate", name))
    updated = tuple(row._replace(index=indices[row.address]) for row in functions)
    placement = assign_function_indices(CallGraph((), (), (), ()), (), (), updated)
    return UserFunctionOrder(tuple(candidates), tuple(assignments), tuple(diagnostics), placement)


def function_order_outputs(indices: Mapping[int, int | None], primary: Mapping[int, bytes],
                           aliases: Mapping[int, Sequence[bytes]], plt: Collection[int]) -> tuple[bytes, bytes]:
    """Render the indexed functions and the corresponding linker section names."""
    ordered = sorted((index, address) for address, index in indices.items() if index is not None and address not in plt)
    function_names, sections = [], []
    for _, address in ordered:
        name = primary[address]
        function_names.append(name + b"\n")
        indentation = b""
        for alias in sorted((name, *aliases.get(address, ()))):
            parts = alias.split(b"/")
            if len(parts) <= 2:
                sections.append(indentation + b".text." + parts[0] + b"\n")
                indentation = b" "
    return b"".join(function_names), b"".join(sections)


class FunctionEmissionOrder(NamedTuple):
    entries: tuple[tuple[int, int], ...]
    emitted: tuple[int, ...]
    duplicate_indices: int
    missing_entries: int


def function_emission_order(indices: Mapping[int, int | None], excluded: Collection[int], *,
                            reorder: bool = True) -> FunctionEmissionOrder:
    """Arrange the writer's function table and select records to emit."""
    addresses = sorted(indices)
    duplicates = 0
    if reorder:
        entries = {}
        indexed_count = 0
        for address in addresses:
            index = indices[address]
            if index is None:
                continue
            duplicates += index in entries
            entries[index] = address
            indexed_count += 1
        unindexed = (address for address in addresses if indices[address] is None)
        entries.update(enumerate(unindexed, indexed_count))
    else:
        entries = dict(enumerate(addresses))
    ordered = tuple(sorted(entries.items()))
    emitted = tuple(address for _, address in ordered if address not in excluded)
    return FunctionEmissionOrder(ordered, emitted, duplicates, len(addresses) - len(ordered))
