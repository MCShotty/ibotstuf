"""Recover which plan definitions Intel broadcasts when every scalar lane already exists."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_plan_operands import is_uniform_plan_value
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_mask_operand import value_table
from .audit_intel_vectorizer_operand_selection import IS_UNIFORM, OperandComparison, read_definitions


RANGES = {
    "classify_live_in_replicate_instruction_and_address_recipes": (IS_UNIFORM, 0x27c2fc),
    "is_extract_or_reduction_result": (0x5422b0, 0x5422c5),
    "is_resume_phi": (0x5422d0, 0x5422db),
}


class UniformityComparison(OperandComparison):
    def classify(self, key):
        p, visits = self.p, []
        hook = p.machine.hook_add(UC_HOOK_CODE, lambda vm, *_: visits.append(vm.reg_read(reg.UC_X86_REG_RCX)),
                                  begin=IS_UNIFORM, end=IS_UNIFORM)
        try:
            actual = self.call(IS_UNIFORM, key) & 255
        finally:
            p.machine.hook_del(hook)
        assert actual in (0, 1) and bool(actual) == is_uniform_plan_value(key, read_definitions(p, key))
        assert visits[0] == key
        return bool(actual), visits

    def recipe(self, kind, *, parameter=0, inputs=()):
        p = self.p
        recipe = p.reserve(0xc0)
        value = recipe + 0x70
        p.put(value + 0x30, "Q", recipe)
        p.put(recipe + 8, "B", kind)
        p.put(recipe + 0xb0, "B", parameter)
        if inputs:
            buf = p.reserve(8 * len(inputs))
            p.put(buf, f"{len(inputs)}Q", *inputs)
            p.put(recipe + 0x20, "Q2I", buf, len(inputs), len(inputs))
        return value

    def catalogue(self):
        p = self.p
        key = self.recipe(3)
        recipe, = p.get(key + 0x30, "Q")
        kinds, opcodes = [], []
        for opcode in range(256):
            p.put(recipe + 0xb0, "B", opcode)
            if self.classify(key)[0]:
                opcodes.append(opcode)
        assert opcodes == [75, 80, 81]
        # The otherwise empty controls carry a true replicate flag or a uniform operand-free GEP.
        for kind in range(37):
            p.put(recipe + 8, "B", kind)
            p.put(recipe + 0xb0, "B", 1)
            if self.classify(key)[0]:
                kinds.append(kind)
        assert kinds == [7, 14]
        return dict(plan_instruction_opcode_values=256, uniform_instruction_opcodes=opcodes,
                    recipe_kind_values=37, uniform_kinds_in_parameter_one_control=kinds)

    def inspect_plan(self, loads, condition, taken, exhaustive):
        p, t = self.p, self.trace.trace
        external = self.start(loads, condition, taken)
        assert external == t.arms.comparison
        actuals = {"external comparison": external, "complement mask": t.arms.other_arm, "joined masks": t.arms.join_value}
        for block, recipes in t.initial.items():
            for index, recipe in enumerate(recipes):
                key = recipe + 0x70
                if p.allocations[recipe] >= 0xa8 and p.get(key + 0x30, "Q") == (recipe,):
                    actuals.setdefault(f"block {block} recipe {index}", key)
        classified = {key: self.classify(key)[0] for key in set(actuals.values())}
        assert classified[external] and not classified[t.arms.other_arm] and not classified[t.arms.join_value]
        arms = [p.get(v - 0x70 + 0xb0, "B")[0] for v in (t.arms.other_arm, t.arms.join_value)]
        assert arms == [70, 29]
        table = self.catalogue() if exhaustive else None

        replicate = self.recipe(7, parameter=1)
        varying = self.recipe(7)
        resume, reduce, extract = (self.recipe(3, parameter=n) for n in (75, 80, 81))
        first = self.recipe(14, inputs=(external, resume))
        shared = self.recipe(14, inputs=(first, first, replicate, reduce, extract))
        early = self.recipe(14, inputs=(varying, shared))
        late = self.recipe(14, inputs=(first, shared, t.arms.other_arm))
        empty = self.recipe(14)
        roots = {"comparison": external, "replicate": replicate, "varying replicate": varying,
                 "shared address operands": shared, "first operand varies": early,
                 "last operand varies": late, "empty address operands": empty,
                 "selected plan complement": t.arms.other_arm, "joined masks": t.arms.join_value}
        want = {"comparison": True, "replicate": True, "varying replicate": False, "shared address operands": True,
                "first operand varies": False, "last operand varies": False, "empty address operands": True,
                "selected plan complement": False, "joined masks": False}
        scalar_keys = sorted(value_table(p, self.state, 0x38, 120))
        scalar = [self.banks(k)[1][0, 0] for k in scalar_keys]
        original, = p.get(external + 0x28, "Q")
        records = {}
        for name, key in roots.items():
            uniform, visits = self.classify(key)
            assert uniform == want[name]
            if key == early:
                assert visits == [early, varying]
            if key == shared:
                assert visits == [shared, first, external, resume, first, external, resume, replicate, reduce, extract]
            if key == late:
                assert visits[-1] == t.arms.other_arm and varying not in visits
            # Populate only presently unbound results, using the native scalar setter for all eight lanes.
            assert self.banks(key) == ({}, {})
            for lane in range(8):
                self.put_scalar(key, 0, lane, original if key == external else scalar[lane % len(scalar)])
            self.query(key, 0, name)
            *_, op, part, anchor = self.log[-1]
            assert (op, part, anchor) == (("broadcast_scalar", 0, 0) if uniform else ("assemble_lanes", 0, 7))
            records[name] = dict(uniform=uniform, examined_values=len(visits), operation=op, anchor_lane=anchor)
        counts = Counter("uniform" if value else "varying" for value in classified.values())
        return counts, records, table


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, operands in ((0x27c266, "rdi, qword ptr [rcx + 0x30]"), (0x27c28a, "0x5422d0"),
                           (0x27c296, "0x5422b0"), (0x27c2c3, hex(IS_UNIFORM)), (0x27c2ef, "eax, byte ptr [rdi + 0xb0]")):
        assert instructions[site].op_str == operands
    probe, totals = UniformityComparison(image), Counter()
    catalog, examples = None, None
    for loads, cc, taken in product((1, 6, 10), (4, 5), (False, True)):
        counts, rows, table = probe.inspect_plan(loads, cc, taken, catalog is None)
        if catalog is None:
            catalog, examples = table, rows
        assert rows == examples
        totals.update(plans=1, actual_uniform_values=counts["uniform"], actual_varying_values=counts["varying"],
                      eight_lane_queries=len(rows), selected_broadcasts=sum(r["uniform"] for r in rows.values()),
                      selected_lane_assemblies=sum(not r["uniform"] for r in rows.values()))
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, totals=dict(totals), catalogue=catalog, eight_lane_controls=examples,
                upstream_release="llvmorg-19.1.7", named_uniform_instructions={75: "ResumePhi", 80: "ComputeReductionResult", 81: "ExtractFromEnd"},
                scope=["classification of distinct imported recipe results and the external comparison in each real selected plan",
                       "isolated kind and opcode controls, nested widened address operands, original classifier and cache-selection calls",
                       "the eight-lane cache controls end at operand selection"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
