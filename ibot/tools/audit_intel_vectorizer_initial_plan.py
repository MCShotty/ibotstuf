"""Trace fixed-width plan construction for generated helpers and call-free sibling loops."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_helper_topology import COUNT_ACCEPTED, SHAPES, HelperTopologyProbe
from .audit_intel_vectorizer_sibling_selection import CASES, SiblingSelectionProbe


WIDTHS, TRIAL, CONSTRUCTED = 0x346AC3, 0x33D003, 0x33BC6D
IMPORT_BLOCK, NEXT_ARM, IMPORT_DONE = 0x33BF20, 0x33BF49, 0x33C9E2
BASIC, IR_BLOCK, REGION = 0x1D9EE78, 0x1D9EEA0, 0x1D9EEC8
RANGES = {
    "widths_given_to_the_planner": (0x346AAB, 0x346AC8),
    "begin_the_width_trial": (0x33CFE4, 0x33D014),
    "construct_the_plan_from_the_loop": (0x33BC42, 0x33BC9C),
    "visit_the_original_blocks": (0x33BEF2, 0x33BF51),
    "record_the_preheader_wrapper_separately": (0x847504, 0x84751E),
}
EXPECTED_EDGES = {
    "vector.ph": ["vector loop"], "source_preheader": [], "vector loop": ["middle.block"],
    "middle.block": ["source_exit", "scalar.ph"], "vector.body": ["vector.latch"], "vector.latch": [],
    "source_exit": [], "scalar.ph": [],
}


def element_count(value):
    return dict(lanes=value & 0xFFFFFFFF, scalable=bool((value >> 32) & 255))


class PlanTrace:
    def __init__(self, probe):
        self.probe = probe
        for site in (WIDTHS, TRIAL, CONSTRUCTED, IMPORT_BLOCK, IMPORT_DONE):
            probe.machine.hook_add(UC_HOOK_CODE, self.observe, begin=site, end=site)
        self.clear()

    def clear(self):
        self.widths, self.trials, self.visits, self.body_recipes = [], [], [], []
        self.graph, self.bindings, self.plan_body = {}, {}, 0
        self.source_blocks, self.header_phis, self.import_order = (), {}, []

    def snapshot(self, plan):
        p = self.probe
        entry, original_preheader = p.get(plan, "2Q")
        queue, seen = [entry, original_preheader], {entry, original_preheader}
        names, successors, predecessors, parents, endpoints = {}, {}, {}, {}, {}
        for block in queue:
            table, = p.get(block, "Q")
            assert table in (BASIC, IR_BLOCK, REGION)
            name = p.read_string(block + 0x10)
            if table == IR_BLOCK:
                source, = p.get(block + 0x98, "Q")
                name = "source_preheader" if block == original_preheader else "source_exit"
                self.bindings[name] = self.source_blocks.index(source)
            elif name == "vector.body":
                self.plan_body = block
            assert name not in names.values()
            names[block] = name
            parents[block], = p.get(block + 0x30, "Q")
            predecessors[block] = p.pointer_vector(block + 0x38)
            successors[block] = p.pointer_vector(block + 0x50)
            endpoints[block] = p.get(block + 0x70, "2Q") if table == REGION else ()
            for child in (*successors[block], *endpoints[block]):
                if child not in seen:
                    seen.add(child)
                    queue.append(child)
        assert names[entry] == "vector.ph" and self.plan_body
        for block, name in names.items():
            assert set(predecessors[block]) == {v for v in queue if block in successors[v]}
            targets = [names[target] for target in successors[block]]
            self.graph[name] = dict(successors=targets, parent=names.get(parents[block]),
                                    region_endpoints=[names[target] for target in endpoints[block]])
            assert not parents[block] or parents[block] in names
            assert targets == EXPECTED_EDGES[name]
        assert self.graph["vector loop"]["region_endpoints"] == ["vector.body", "vector.latch"]
        assert {name for name, info in self.graph.items() if info["parent"] == "vector loop"} == {
            "vector.body", "vector.latch"}
        assert set(names.values()) == EXPECTED_EDGES.keys()

    def recipes(self, block=None, *, mask_names=None):
        p = self.probe
        owner = self.plan_body if block is None else block
        head = owner + 0x80
        link, = p.get(head + 8, "Q")
        result, seen = [], set()
        while link != head:
            assert link not in seen
            seen.add(link)
            recipe = link - 0x48
            assert p.get(recipe + 0x60, "Q") == (owner,)
            kind, = p.get(recipe + 8, "B")
            row = dict(kind=kind, source=None)
            if mask_names is not None:
                operands = p.pointer_vector(recipe + 0x20)
                row["operand_count"] = len(operands)
                row["mask_operands"] = [dict(index=i, value=mask_names[v])
                                        for i, v in enumerate(operands) if v in mask_names]
                if kind == 3:
                    row["instruction_opcode"], = p.get(recipe + 0xB0, "B")
            if kind == 31:
                origin, = p.get(recipe + 0xA8, "Q")
                assert p.get(recipe + 0x98, "Q") == (origin,)
                row["induction_register"] = self.header_phis[origin]
            if kind == 36:
                abstract, = p.get(recipe + 0xA8, "Q")
                decoded, = p.get(abstract + 0x38, "Q")
                for index, block in enumerate(self.source_blocks):
                    start, end = p.get(block, "2Q")
                    if start <= decoded < end and (decoded - start) % 32 == 0:
                        row["source"] = dict(block=index, instruction=(decoded - start) // 32,
                                             opcode=p.opcode_name(p.get(decoded, "I")[0]))
                        break
                assert row["source"] is not None
            result.append(row)
            following, = p.get(link + 8, "Q")
            assert p.get(following, "Q") == (link,)
            link = following
        return result

    def observe(self, machine, pc, size, data):
        p = self.probe
        if pc == WIDTHS:
            self.widths.append([element_count(machine.reg_read(reg))
                                for reg in (x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8)])
        elif pc == TRIAL:
            self.trials.append([element_count(v) for v in p.get(machine.reg_read(x86.UC_X86_REG_R8), "2Q")])
        elif pc == CONSTRUCTED:
            owner = p.clone or p.function
            self.source_blocks = p.pointer_vector(owner + 0x3E0)
            lifted = p.read_tree(p.get(p.module, "Q")[0])[owner]
            self.header_phis = {phi: p.get(phi + 0x110, "I")[0] for phi in p.read_vector(lifted + 0xD0)}
            plan, = p.get(machine.reg_read(x86.UC_X86_REG_R13), "Q")
            assert p.allocations[plan] == 0x210 and not self.graph
            self.snapshot(plan)
        elif pc == IMPORT_BLOCK:
            start = machine.reg_read(x86.UC_X86_REG_RSI)
            end, = p.get(machine.reg_read(x86.UC_X86_REG_RBP) - 8, "Q")
            remaining = p.get(start, f"{(end - start) // 8}Q")
            if not self.visits:
                self.import_order = [self.source_blocks.index(b) for b in remaining]
            self.visits.append(self.source_blocks.index(remaining[0]))
            self.body_recipes.append(self.recipes())
        else:
            self.body_recipes.append(self.recipes())

    def report(self):
        eight = dict(lanes=8, scalable=False)
        assert self.widths == [[eight, eight]] and self.trials == [[eight, dict(lanes=16, scalable=False)]]
        assert [r["kind"] for r in self.body_recipes[0]] == [30]
        return dict(requested_widths=self.widths[0], trial_range=self.trials[0], source_bindings=self.bindings,
                    import_order=self.import_order, observed_blocks=self.visits, body_recipes=self.body_recipes)


class HelperPlanProbe(HelperTopologyProbe):
    continuing = False
    shapes = {**SHAPES, **{f"head_{counts[0]}": (counts, *SHAPES["separate_returns"][1:])
                           for counts in ((1, 7, 8), (6, 5, 5), (10, 3, 3))}}

    def observe_count(self, machine, pc, size, data):
        if pc != COUNT_ACCEPTED or not self.continuing:
            super().observe_count(machine, pc, size, data)

    def plan(self, trace, header_loads, condition, taken_exit):
        result = self.run(f"head_{header_loads}", "branch_and_returns", condition, taken_exit)
        assert result["outcome"] == "count_accepted"
        self.continuing = True
        self.machine.ctl_flush_tb()
        self.machine.emu_start(COUNT_ACCEPTED, NEXT_ARM, count=4_000_000)
        self.continuing = False
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == NEXT_ARM
        assert self.source_graph(self.function) == self.source_caller and self.source_graph(self.helper) == self.source_helper
        assert self.get(self.body_slot, "Q") == (self.output_before,) and not self.fixture_relinks
        report = trace.report()
        assert report["source_bindings"] == {"source_preheader": 0, "source_exit": 5}
        assert sorted(report["import_order"]) == [1, 2, 3, 4] and report["observed_blocks"] == report["import_order"][:2]
        before, after = report["body_recipes"]
        assert before == after[:1] and [r["kind"] for r in after] == [30, 31, *([36] * header_loads)]
        assert after[1]["induction_register"] == 400
        assert [r["source"] for r in after[2:]] == [
            dict(block=1, instruction=i, opcode="VMOVSSrm") for i in range(header_loads)]
        return dict(header_loads=header_loads, helper_condition=condition, caller_taken_exit=taken_exit, **report)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, expected in ((WIDTHS, "0x33cf80"), (TRIAL, "0x33bbc0"), (0x33BC68, "0x845290")):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", expected)
    helper = HelperPlanProbe(image)
    initialize_terminal_trap(helper, image)
    trace = PlanTrace(helper)
    helpers, siblings, skeleton = [], [], None
    for header_loads, cond, taken in product((1, 6, 10), (4, 5), (False, True)):
        trace.clear()
        helpers.append(helper.plan(trace, header_loads, cond, taken))
        if skeleton is None:
            skeleton = trace.graph
        assert trace.graph == skeleton

    sibling = SiblingSelectionProbe(image)
    initialize_terminal_trap(sibling, image)
    trace = PlanTrace(sibling)
    for mode, sig_exit, load_exit in product(CASES, (False, True), (False, True)):
        trace.clear()
        result = sibling.inspect(mode, sig_exit, load_exit)
        observed = None
        if result["lowered_heads"]:
            assert trace.graph == skeleton
            observed = trace.report()
            assert observed["source_bindings"] == {"source_preheader": 3, "source_exit": 5}
            assert observed["import_order"] == observed["observed_blocks"] == [4]
            before, after = observed["body_recipes"]
            assert before == after[:1] and [r["kind"] for r in after] == [30, 31, 36]
            assert after[1]["induction_register"] == sibling.register_ids["RAX"]
            assert after[2]["source"] == dict(block=4, instruction=0, opcode="VMOVSSrm")
        else:
            assert not any((trace.widths, trace.trials, trace.graph, trace.visits))
        siblings.append(dict(mode=mode, signature_taken_exit=sig_exit, load_taken_exit=load_exit, plan=observed,
                             driver_returned=result["driver_returned"], packed_body=result["packed_body"]))
    recipe_counts = Counter(r["source"]["opcode"] for case in helpers for r in case["body_recipes"][-1] if r["source"])
    assert recipe_counts == {"VMOVSSrm": 68}
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, initial_graph=skeleton, naturally_counted_helpers=helpers,
                callers=siblings, helper_header_recipes_by_source=dict(recipe_counts))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
