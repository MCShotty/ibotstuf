"""Compare the live guarded call graph, HFSort placement, published entries and executed image."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.decoded_call_promotion import annotation_value
from ibot.reference.function_order import FunctionCluster, FunctionPlacement
from .audit_intel_dispatched_call_promotion import compare_setting, prepare_dispatcher
from .audit_intel_function_order_pipeline import (
    APPLIED, ASSIGNED, CONSTRUCT, DEFAULT_FUNCTION_MODE, FLAGS, FUNCTION_MODE, FUNCTION_WORKER,
    INVALID_INDEX, NORMALIZED, VERBOSITY, NativeFunctionOrderPipeline,
)
from .audit_intel_guard_writer_symbols import WriterSymbolModule
from .audit_intel_guarded_block_layout import LayoutDispatcher
from .audit_intel_guarded_caller_image import (
    HOST_SECTION, HOST_STRIDE, MODULE_RVA, STATIC_RVA, HostRuns, encodings, expected_paths, runtime_copies,
)
from .audit_intel_guarded_module_image import ModuleExecution, call_trace, emit_module
from .audit_intel_inlined_function_placement import ORDER, compare_graph
from .audit_intel_module_callsite_selection import CALL_SP, GPRS
from .audit_intel_multiblock_caller_image import assemble_source


class FunctionOrderModule(WriterSymbolModule):
    def __init__(self, image):
        super().__init__(image)
        self.observation = NativeFunctionOrderPipeline()
        self.observation.get = self.get
        for rva, hook in ((NORMALIZED, self.observation.record_graph), (ASSIGNED, self.observation.record_placement)):
            self.vm.hook_add(UC_HOOK_CODE, hook, begin=self.base + rva, end=self.base + rva)

    def fixture(self, pattern, permuted):
        super().fixture(pattern, permuted)
        self.put(self.owners[0] + 0x1a8, "Q", self.root_count)
        for owner in self.owners:
            self.put(owner + 0x290, "I", INVALID_INDEX)
        self.placement, self.reconstructed = None, None

    def order_functions(self):
        state = self.reserve(0xd0)
        graph = state + 0x10
        assert self.call(CONSTRUCT, graph) == graph
        view = self.observation
        view.functions, view.pass_state = self.owners, state
        view.graph, view.placement = None, None
        for _, address, _, _, value in FLAGS:
            self.put(self.base + address, "B", value)
        self.put(self.base + FUNCTION_MODE, "B", DEFAULT_FUNCTION_MODE)
        self.put(self.base + VERBOSITY, "I", 0)
        self.vm.reg_write(reg.UC_X86_REG_RSP, CALL_SP)
        for register, value in zip(GPRS[:3], (state, 0, self.context), strict=True):
            self.vm.reg_write(register, value)
        self.run(FUNCTION_WORKER, self.base + APPLIED)
        assert self.get(self.context + 0x424, "B") == (1,) and view.graph is not None
        frame = self.vm.reg_read(reg.UC_X86_REG_RBP)
        self.clusters = []
        for record in view.vector(frame - 0x68, 0x40):
            samples, size, density, frozen = self.get(record + 0x20, "QI4xdB")
            self.clusters.append(FunctionCluster(view.ordinals(record + 8), samples, size, density, bool(frozen)))
        self.placement = FunctionPlacement({f: self.get(f + 0x290, "I")[0] for f in self.owners}, *view.placement)

    def compare_order(self, order):
        view = self.observation
        assert order.node_addresses == tuple(self.owners[i] for i in view.node_order)
        compare_graph(view.graph, order.graph)
        assert tuple(self.clusters) == order.clusters and self.placement == order.placement
        self.reconstructed = order


class FunctionOrderDispatcher(LayoutDispatcher):
    def run_pass(self, vm, address, size, data):
        super().run_pass(vm, address, size, data)
        if self.timeline[-1] == ("run", ORDER):
            self.module.order_functions()
            self.boundaries[ORDER] = self.module.snapshot()


def cases():
    for relative, inline, root_count, selection, included in product(
            (False, True), (False, True), (100, 5000), (None, 60, 99), (3, 7)):
        yield relative, inline, root_count, selection, included, True
    for relative, inline in product((False, True), repeat=2):
        yield relative, inline, 100, 99, 7, False


def audit(dll):
    sha, dispatcher = prepare_dispatcher(dll, dispatcher_type=FunctionOrderDispatcher, module_type=FunctionOrderModule)
    engine = ModuleExecution(pefile.PE(str(dll), fast_load=True))
    vm = dispatcher.module
    totals, transfers, examples, orders = Counter(), Counter(), {}, Counter()
    digest, observed = hashlib.sha256(), {}
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        encode, describe = encodings(directory)
        host = HostRuns(directory)
        for index, case in enumerate(cases()):
            relative, inline, vm.root_count, percentage, mask, reorder = case
            vm.shape, vm.nested, vm.swapped, vm.prefix_call = "backedge", True, True, True
            settings = {"DoICP": percentage is not None, "DoInline": inline, "StaticBT": relative, "FunctionReorder": reorder}
            stats, _, final = compare_setting(dispatcher, "balanced", percentage or 0, False, settings, True, True, False,
                                              False, with_block_layout=True, describe=describe, verify_schedule=vm.verify_schedule,
                                              on_function_order=vm.compare_order)
            root, ordering = vm.owners[0], vm.reconstructed
            assert (ordering is not None) == reorder
            all_entries = ordering.emission.emitted if reorder else tuple(vm.owners)
            included = {root, *(f for n, f in enumerate(vm.owners[2:]) if mask & (1 << n))}
            selected = [f for f in all_entries if f in included]
            source, extents, order = assemble_source(vm, directory)
            _, native, portable, static, pe_hash = emit_module(engine, vm, encode, final, selected, source, extents,
                                                              indices=vm.placement.indices if reorder else None)
            caller_offset = portable.image.extents[root][0]
            selected_ordinals = tuple(vm.owners.index(f) for f in selected)
            orders[str(selected_ordinals)] += 1
            base = HOST_SECTION + index * HOST_STRIDE - MODULE_RVA
            intel, reconstructed = runtime_copies(engine, native, portable, base)
            translated = {n: portable.image.extents[f] for n, f in enumerate(vm.owners[2:]) if f in included}
            hot = expected_paths(dispatcher)
            nested_survives = any(r.location == 0x5870 and r.opcode == "CALL64pcrel32"
                                  for b in final[vm.owners[2]].blocks for r in b.code)

            def trace(body, entry):
                return call_trace(source, body, base, entry, translated, order, hot, vm.shape, True, nested_survives,
                                  caller_offset=caller_offset)[0]

            visits = trace(intel, MODULE_RVA + 0x2000)
            transfers.update(visits)
            is_pic = all(row[0] != 0 for row in native.original_fixups)
            if is_pic:
                assert trace(static, STATIC_RVA) == visits
                totals["static_invocations_traced"] += visits["executions"]
            host.add(index, source, intel, reconstructed, static if is_pic else None, order, branching=True, backedge=True,
                     nested=True, caller_offset=caller_offset)
            totals.update(modules=1, pass_boundaries=stats["compared_boundaries"], emitted_functions=len(selected),
                          reordered_images=selected != sorted(selected), caller_inside_section=int(caller_offset > 0),
                          local_relocations=len(native.fixups), source_relocations=len(native.original_fixups))
            result = dict(case=case, order=selected_ordinals, caller_offset=caller_offset, pe_sha256=pe_hash)
            if reorder:
                live = dispatcher.boundaries[ORDER]
                annotated = sum(row.opcode in ("CALL64r", "CALL64m") and annotation_value(row, vm.tags.call_profile) is not None
                                for f in live.values() for b in f.blocks for row in b.code)
                names = tuple(vm.owners.index(f) for f in ordering.node_addresses)
                arcs = sorted((names[a.caller], names[a.callee], a.weight, a.average_offset) for a in ordering.graph.arcs)
                totals.update(function_order_passes=1, normalized_arcs=len(arcs), live_indirect_profiles=annotated)
                result.update(arcs=arcs, node_sizes=tuple((n, row.size) for n, row in zip(names, ordering.graph.nodes, strict=True)),
                              retained_indirect_profiles=annotated, assigned_indices=tuple(vm.placement.indices.values()))
                observed[relative, inline, vm.root_count, percentage, mask] = result
            digest.update(json.dumps(result, separators=(",", ":")).encode() + b"\n")
        totals["hardware_entry_executions"] = host.run()
    for (relative, inline, count, pct, mask), row in observed.items():
        if pct == 99:
            prior = observed[relative, inline, count, None, mask]
            totals["promotion_comparisons"] += 1
            totals["promotion_changed_edges_or_weights"] += [a[:3] for a in prior["arcs"]] != [a[:3] for a in row["arcs"]]
            if prior["order"] != row["order"]:
                totals["promotion_changed_emitted_order"] += 1
                examples.setdefault("promotion_changes_placement", dict(before=prior, after=row))
            if not inline:
                later = observed[relative, True, count, pct, mask]
                totals["inlining_comparisons"] += 1
                if row["order"] != later["order"]:
                    totals["inlining_changed_emitted_order"] += 1
                    examples.setdefault("inlining_changes_placement", dict(before=row, after=later))
        if row["caller_offset"] and row["retained_indirect_profiles"]:
            examples.setdefault("caller_after_helper_with_indirect_profiles", row)
    assert totals["caller_inside_section"] and totals["live_indirect_profiles"] and totals["promotion_changed_edges_or_weights"]
    return dict(sha256=sha, totals=totals, runtime_transfers=transfers, emitted_orders=orders, comparisons_sha256=digest.hexdigest(),
                examples=examples, scope=["five live single-fragment functions, quality-one profiles and default HFSort options",
                                         "original call graph, clustering and assigned indices through the native writer's exclusion and symbol binding",
                                         "the input uses generated arithmetic functions and original function pointers"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
