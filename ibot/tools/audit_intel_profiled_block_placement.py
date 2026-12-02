"""Follow block placement, HFSort and branch repair through the native dispatcher on one module."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.decoded_function_order import order_decoded_functions
from ibot.reference.inline_traversal import InlineInstruction
from . import audit_intel_default_block_order as general
from . import audit_intel_inline_late_cfg as late
from . import audit_intel_inline_profile_layout as layout
from .audit_intel_dispatched_inlining import ADDRESSES, COUNTS, LAYOUTS, STAGES, SYMBOLS, Case, descriptor, prepare_dispatcher
from .audit_intel_inlined_function_placement import (
    ENTRIES, ORDER, FunctionEmissionOrderProbe, OrderedDispatcher, OrderedModuleProbe, compare_case,
)
from .audit_intel_pass_sequence import FIXUP
from .audit_intel_x86_emission import ENCODER
from .audit_intel_x86_shortening import SUBTARGET, map_ranges


REORDER = 0x1769BC
STAGE_NAMES = {**STAGES, REORDER: "block order", ORDER: "function order", FIXUP: "branch repair"}


def describe(row):
    if row.opcode in ("JMP_1", "JMP_4"):
        return InlineInstruction(2 if row.opcode == "JMP_1" else 5)
    return descriptor(row)


def symbol_map(case):
    return {a: {b: a + 16 * b for b in range(n)} for a, n in zip(ADDRESSES, (len(case.layout), 1, 1), strict=True)}


class BlockPlacementProbe(OrderedModuleProbe):
    heap_size = 0x40000
    max_allocation_size = 0x18000

    def __init__(self, image):
        super().__init__(image)
        code = (*layout.RANGES.values(), *layout.SUPPORT, *late.RANGES.values(), *general.RANGES.values(), *general.SUPPORT)
        map_ranges(self.machine, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        tables = {layout.SMALL_TSP_TABLE: (layout.SOLVE, layout.RELEASE), **general.TABLES}
        data = (*general.READ_ONLY, *((a, a + size) for a, size in general.CONSTANTS), (0x39DF10, 0x39DF50),
                *((a, a + 8 * len(methods)) for a, methods in tables.items()))
        map_ranges(self.machine, image, data, UC_PROT_READ, reuse_pages=True)
        flags = (layout.BLOCK_MODE, layout.SMALL_THRESHOLD, layout.BRANCH_CLUSTERS, layout.REORDER_DIAGNOSTICS,
                 *late.MODE_FLAGS, *(o.address for o in general.OPTIONS.values()))
        for page in {a & -0x1000 for a in flags}:
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for table, entries in tables.items():
            self.put(table, f"{len(entries)}Q", *entries)
        for slot, worker in late.BUILDER_METHODS.items():
            self.put(slot, "Q", worker)
        self.put(layout.BLOCK_MODE, "B", layout.DEFAULT_BLOCK_MODE)
        self.put(layout.SMALL_THRESHOLD, "I", layout.DEFAULT_SMALL_THRESHOLD)
        self.put(layout.BRANCH_CLUSTERS, "B", 0)
        self.put(layout.REORDER_DIAGNOSTICS, "I", 0)
        for name, option in general.OPTIONS.items():
            self.put(option.address, "I" if option.store == option.initializer else "d", getattr(general.DEFAULT_PARAMETERS, name))
        self.put(general.NO_THREADS, "B", 1)
        for worker, name in ((layout.SOLVE, "precise"), (general.EXT_SOLVER, "ExtTSP")):
            self.machine.hook_add(UC_HOOK_CODE, self.note_solver, name, begin=worker, end=worker)

    def note_solver(self, uc, address, size, name):
        self.solvers.append((self.reordering, name))

    def prepare_profile(self, case, entries, states):
        super().prepare_profile(case, entries, states)
        target = self.reserve(0x40)
        self.put(target + 0x20, "I", 0x26)
        self.put(self.context + 0x380, "Q", target)
        self.put(self.context + 0x3B0, "Q", ENCODER)
        self.put(self.context + 0x3D0, "Q", SUBTARGET)
        self.solvers = []
        self.repaired_offsets = None
        symbols = symbol_map(case)
        for address, fn in zip(ADDRESSES, self.functions, strict=True):
            for ptr in self.pointer_vector(fn + 0x3E0):
                self.put(ptr + 0x90, "2I", 1, 0)
                symbol, = self.get(ptr + 0x70, "Q")
                self.symbol_addresses[symbol] = symbols[address][self.block_ids[ptr][1]]

    def reorder(self):
        callback, stats = self.reserve(0x20), self.reserve(8)
        self.put(callback, "2Q", self.context, stats)
        changes = 0
        for i, fn in enumerate(self.functions):
            self.reordering = i
            before = self.pointer_vector(fn + 0x410)
            self.call(layout.REORDER, ((UC_X86_REG_RCX, callback), (UC_X86_REG_RDX, fn)), count=8_000_000)
            changes += before != self.pointer_vector(fn + 0x410)
        assert self.get(stats, "Q") == (changes,)

    def fix_branches(self):
        self.put(self.result, "Q", 1)
        value = self.call(late.FIX_BRANCHES, ((UC_X86_REG_RDX, self.result), (UC_X86_REG_R8, self.context)), count=700_000)
        assert value == self.result and self.get(self.result, "Q") == (0,)
        if self.live_order is not None and all(self.get(fn + 0x1A8, "Q")[0] != UNKNOWN_COUNT for fn in self.functions):
            # Remeasure all three admitted functions in a separate graph without installing a second placement.
            graph = self.reserve(0xC0)
            self.create_call_graph(graph, all_fragments=True, weighted=True, omit_self_calls=True)
            _, _, _, _, arcs = self.read_graph(graph)
            self.repaired_offsets = {(ADDRESSES[i], ADDRESSES[j]): (w, offset / w if w else offset)
                                     for (i, j), (w, offset) in arcs.items()}


class BlockDispatcher(OrderedDispatcher):
    def run_pass(self, machine, address, size, data):
        super().run_pass(machine, address, size, data)
        _, site = self.timeline[-1]
        if site == REORDER:
            self.module.reorder()
        elif site == FIXUP:
            self.module.fix_branches()
        else:
            return
        self.snapshots[site] = self.module.snapshot()


def configurations():
    for order, counts, nested, inline in product(LAYOUTS, (*COUNTS, (0, 0, 99, 0, 0), (0, 67, 0, 0, 50)),
                                                 (False, True), (False, True)):
        yield Case(order, counts, "nops", nested, False), ENTRIES[0], {"DoInline": int(inline)}
    for n, padding, hot, remove in product((9, 10, 11, 12), ("nops", "add"), (True, False), (True, False)):
        order = (0, 3, 1, *range(5, n), 2, 4)
        counts = tuple(70 if i == 2 else (17 if i % 3 == 1 else 0) for i in range(n))
        yield Case(order, counts, padding, True, True), ENTRIES[1] if hot else (UNKNOWN_COUNT, 40, 11), {"DoRemoveNops": int(remove)}
    for n, option in product((5, 11, 12), ("DoReorder", "DoNormalizeCFG", "FunctionReorder")):
        order = (0, 4, 1, *range(5, n), 2, 3)
        yield Case(order, tuple(60 if i == 2 else 0 for i in range(n))), ENTRIES[0], {option: 0}


def fallthrough_path(function, symbols):
    """Follow the actual terminal instructions and physical adjacency, independently of the logical CFG."""
    symbol_to_label = {s: label for label, s in symbols.items()}
    blocks = {b.label: b for b in function.blocks}
    path, label = [], function.entry
    while label not in path:
        path.append(label)
        block = blocks[label]
        last = block.code[-1] if block.code else None
        if last is not None and last.opcode == "RET64":
            assert not block.successors
            return path
        if last is not None and last.opcode.startswith("JMP_"):
            (kind, symbol), = last.operands
            assert kind == 5
            label = symbol_to_label[symbol]
        else:
            label = function.layout[function.layout.index(label) + 1]
        assert [e.target for e in block.successors] == [label]
    raise AssertionError("A finite arithmetic fixture acquired a cycle")


def audit(dll):
    sha, dispatcher = prepare_dispatcher(dll, dispatcher_type=BlockDispatcher, module_type=BlockPlacementProbe)
    writer = FunctionEmissionOrderProbe(dispatcher.module.image)
    totals, witnesses, digest = Counter(), {}, hashlib.sha256()
    for case, entries, settings in configurations():
        symbols = symbol_map(case)
        source, run = compare_case(dispatcher, writer, case, entries, (2, 2, 2), settings,
                                   block_symbols=symbols, describe=describe, extra_sites=(REORDER, FIXUP))
        stages = dispatcher.snapshots
        root = ADDRESSES[0]
        physical = {STAGE_NAMES[site]: fs[root].layout for site, fs in stages.items()}
        new = run.module.functions[root]
        path = fallthrough_path(new, symbols[root])
        assert path == [b for b in case.layout if b in new.layout]
        jumps = [(b.label, r.operands[0][1]) for b in new.blocks for r in b.code if r.opcode == "JMP_1"]
        solver_names = [name for fn, name in dispatcher.module.solvers if fn == 0]
        if REORDER in stages:
            size = len(stages[REORDER][root].layout)
            expected = [] if entries[0] == UNKNOWN_COUNT else ["precise" if size <= 10 else "ExtTSP"]
            assert solver_names == expected, (case, solver_names, expected)
        else:
            assert not solver_names
        totals.update(modules=1, compared_boundaries=len(stages), final_local_jumps=len(jumps),
                      changed_physical_orders=new.layout != tuple(path), **Counter(solver_names))
        offsets = None
        if run.ordering is not None:
            at_order = run.ordering
            after = order_decoded_functions(stages[FIXUP], SYMBOLS, describe)
            before_offsets = [(a.caller, a.callee, a.average_offset) for a in at_order.graph.arcs]
            after_offsets = [(a.caller, a.callee, a.average_offset) for a in after.graph.arcs]
            if dispatcher.module.repaired_offsets is not None:
                assert dispatcher.module.repaired_offsets == {
                    (after.node_addresses[a.caller], after.node_addresses[a.callee]): (a.weight, a.average_offset)
                    for a in after.graph.arcs
                }
                totals["native_graphs_remeasured_after_repair"] += 1
            if before_offsets != after_offsets:
                totals["call_offsets_changed_after_HFSort"] += 1
                offsets = dict(at_HFSort=before_offsets, after_repair=after_offsets, node_addresses=at_order.node_addresses)
        witness = dict(case=case._asdict(), entries=entries, settings=settings, physical=physical, executed_blocks=path,
                       source_order=source[root].layout, repaired_jumps=jumps, solver=solver_names, offsets=offsets)
        if offsets and jumps and "HFSort measured before jump insertion" not in witnesses:
            witnesses["HFSort measured before jump insertion"] = witness
        if len(case.layout) == 11 and case.padding == "nops" and entries == ENTRIES[1] and solver_names:
            witnesses.setdefault("eleven input blocks, " + solver_names[0], witness)
        digest.update(json.dumps(witness, separators=(",", ":")).encode() + b"\n")
    assert len(witnesses) == 3 and totals["final_local_jumps"] > 0
    return dict(sha256=sha, comparison=dict(totals), state_sha256=digest.hexdigest(), witnesses=witnesses,
                fixtures=["same decoded module at seven dispatcher call sites, other pass bodies supplied success",
                          "3 to 12 surviving caller blocks, single-fragment physical fallthrough, quality-one profiles",
                          "original precise TSP or ExtTSP, HFSort and full native branch repair in dispatcher order"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
