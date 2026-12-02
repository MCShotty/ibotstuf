"""Compare Intel's default HFSort and writer order on the live module left by its inliner."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
import math
from pathlib import Path

from unicorn.x86_const import UC_X86_REG_RCX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.decoded_function_order import dispatch_ordered_inlining
from ibot.reference.function_order import ProfiledFunction
from ibot.reference.pass_dispatch import DEFAULT_SETTINGS
from .audit_intel_dispatched_inlining import (
    ADDRESSES, COUNTS, LAYOUTS, STAGES, SYMBOLS, Case, ModuleDispatcher, ModuleProbe, descriptor, prepare_dispatcher,
)
from .audit_intel_function_emission_order import ORIGINAL_BASE, FunctionEmissionOrderProbe
from .audit_intel_function_order_pipeline import CONSTRUCT, FLAGS, INVALID_INDEX, WRITER_HEAP, NativeFunctionOrderPipeline


ORDER = 0x176DA8
ENTRIES = ((100, 40, 11), (14, 250, 720), (0, 79, 81), (30, UNKNOWN_COUNT, 23))


class OrderedModuleProbe(NativeFunctionOrderPipeline, ModuleProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_function_order_pipeline(image)

    def prepare_profile(self, case, entries, states):
        self.prepare(case)
        for i, (ptr, address, entry, state) in enumerate(zip(self.functions, ADDRESSES, entries, states, strict=True)):
            self.put(ptr + 0x60, "Q", address)
            self.put(ptr + 0x2B, "B", state)
            self.put(ptr + 0x290, "I", INVALID_INDEX)
            self.put(ptr + 0x1A8, "Q", entry)
            if i:
                block, = self.pointer_vector(ptr + 0x3E0)
                self.put(block + 0x98, "Q", entry)
        self.live_order = None

    def apply_function_order(self):
        self.pass_state = self.reserve(0xD0)
        graph = self.pass_state + 0x10
        assert self.call(CONSTRUCT, ((UC_X86_REG_RCX, graph),), count=10_000) == graph
        rows = tuple(ProfiledFunction(a, None, self.get(f + 0x1A8, "Q")[0], 1.0)
                     for a, f in zip(ADDRESSES, self.functions, strict=True))
        # Only construct the pass object. The graph builder consumes the same functions the inliner edited.
        self.live_order = self.order_prepared(rows, tuple(flag[-1] for flag in FLAGS))


class OrderedDispatcher(ModuleDispatcher):
    def run_pass(self, machine, address, size, data):
        super().run_pass(machine, address, size, data)
        if self.timeline[-1] == ("run", ORDER):
            self.module.apply_function_order()
            self.snapshots[ORDER] = self.module.snapshot()


def native_emit_order(writer, module, enabled):
    # The writer fixture uses a different image base. Preserve RVAs and copy the published indices from the module.
    base_change = ORIGINAL_BASE - ADDRESSES[0] + 0x1000
    rows = []
    for ptr, address in zip(module.functions, ADDRESSES, strict=True):
        index, = module.get(ptr + 0x290, "I")
        rows.append(ProfiledFunction(address + base_change, None if index == INVALID_INDEX else index,
                                     module.get(ptr + 0x1A8, "Q")[0], 1.0))
    writer.cursor, writer.allocations, writer.locked = WRITER_HEAP, {}, False
    result = writer.emit(writer.seed_functions(rows), (), enabled)
    assert result.missing_entries == 0 and result.duplicate_indices == 0
    return tuple(address - base_change for address in result.emitted)


def compare_graph(native, reconstructed):
    assert native.nodes == reconstructed.nodes and native[2:] == reconstructed[2:]
    arcs = {(row.caller, row.callee): row for row in native.arcs}
    assert len(arcs) == len(reconstructed.arcs)
    for row in reconstructed.arcs:
        measured = arcs[row.caller, row.callee]
        assert all(left == right or math.isnan(left) and math.isnan(right) for left, right in zip(measured, row, strict=True))


def compare_case(dispatcher, writer, case, entries, states, settings, *, block_symbols=None, describe=descriptor,
                 extra_sites=()):
    module = dispatcher.module
    module.prepare_profile(case, entries, states)
    source = module.snapshot()
    dispatcher.snapshots, dispatcher.late_setting = {}, None
    options = {slot: settings.get(name, DEFAULT_SETTINGS[name]) for name, slot in dispatcher.slots.items()}
    timeline, errors, _ = dispatcher.dispatch(options, (), 0, False)
    assert not errors

    def observe(site, current):
        if site.call_rva in STAGES or site.call_rva == ORDER or site.call_rva in extra_sites:
            assert current == dispatcher.snapshots[site.call_rva], (case, entries, states, site,
                                                                   current, dispatcher.snapshots[site.call_rva])

    admitted = {address for address, state in zip(ADDRESSES, states, strict=True) if state == 2}
    result = dispatch_ordered_inlining(source, SYMBOLS, describe, settings, top_down=case.top_down, cascade=case.cascade,
                                       graph_members=admitted, block_symbols=block_symbols, on_pass=observe)
    assert result.module.functions == module.snapshot()
    assert [site.call_rva for site in result.module.dispatch.calls] == [site for op, site in timeline if op == "run"]
    ordering = result.ordering
    assert (ordering is None) == (module.live_order is None)
    if ordering is not None:
        clusters, placement = module.live_order
        assert ordering.node_addresses == tuple(ADDRESSES[i] for i in module.node_order)
        compare_graph(module.graph, ordering.graph)
        assert clusters == ordering.clusters and placement == ordering.placement
    written = native_emit_order(writer, module, ordering is not None)
    assert written == result.emit_order, (case, entries, states, written, result.emit_order)
    return source, result


def configurations():
    for layout, counts, entries, (nested, leaf, top) in product(
        LAYOUTS, COUNTS, ENTRIES, ((False, True, False), (True, False, False), (True, True, False), (True, True, True)),
    ):
        case = Case(layout, counts, "nops", nested, leaf, top)
        for enabled in (0, 1):
            yield case, entries, (2, 2, 2), {"DoInline": enabled}
    for padding, states, option in product(("add", "anchor", "preserve"), ((2, 1, 2), (1, 1, 1)),
                                           ("FunctionReorder", "DoNormalizeCFG", "DoRemoveNops", "DoInline")):
        yield Case(LAYOUTS[1], COUNTS[2], padding, True, True), ENTRIES[1], states, {option: 0}


def summarize(result):
    order, inline = result.ordering, result.module.inlining
    summary = dict(emit_order=tuple(ADDRESSES.index(a) for a in result.emit_order),
                   cloned_calls=len(inline.clones) if inline else 0,
                   entry_counts=tuple(result.module.functions[a].count for a in ADDRESSES))
    if order is not None:
        to_input = tuple(ADDRESSES.index(a) for a in order.node_addresses)
        summary.update(node_order=to_input, nodes=order.graph.nodes,
                       calls=tuple((to_input[arc.caller], to_input[arc.callee], arc.weight, arc.average_offset)
                                   for arc in order.graph.arcs),
                       clusters=tuple(tuple(to_input[n] for n in cl.functions) for cl in order.clusters))
    return summary


def audit(dll):
    sha, dispatcher = prepare_dispatcher(dll, dispatcher_type=OrderedDispatcher, module_type=OrderedModuleProbe)
    writer = FunctionEmissionOrderProbe(dispatcher.module.image)
    totals, permutations, digest, witnesses = Counter(), Counter(), hashlib.sha256(), {}
    for case, entries, states, settings in configurations():
        _, result = compare_case(dispatcher, writer, case, entries, states, settings)
        summary = summarize(result)
        key = ",".join(map(str, summary["emit_order"]))
        permutations[key] += 1
        totals.update(modules=1, published_orderings=int(result.ordering is not None), native_writer_orders=1,
                      arcs=len(summary.get("calls", ())), changed_address_orders=summary["emit_order"] != (0, 1, 2))
        digest.update(json.dumps((case, entries, states, settings, summary), separators=(",", ":")).encode() + b"\n")
        if states == (2, 2, 2):
            if not settings["DoInline"]:
                previous = summary
                continue
            assert previous["cloned_calls"] == 0
            changed = previous["emit_order"] != summary["emit_order"]
            totals.update(paired_inputs=1, inlining_changed_placement=int(changed),
                          inlining_changed_edges=int(previous["calls"] != summary["calls"]))
            name = "inlining changed final order" if changed else "inlining changed the cluster"
            if (changed or summary["clusters"] != previous["clusters"]) and name not in witnesses:
                witnesses[name] = dict(case=case._asdict(), entries=entries, inlining_off=previous, inlining_on=summary)
    assert len(witnesses) == 2 and totals["inlining_changed_placement"] > 0
    return dict(sha256=sha, method="native dispatcher, same live function objects through HFSort index publication, native writer table",
                fixtures=["three single-fragment decoded functions, direct calls, quality-one profiles",
                          "ordinary direct inlining and both CFG cleanups, other pass bodies supplied success",
                          "writer VM rebases all three original addresses equally and consumes their native indices"],
                comparison=dict(totals), emission_orders=dict(permutations), state_sha256=digest.hexdigest(), witnesses=witnesses)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
