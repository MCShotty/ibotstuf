"""Compare per-part vector operands and first-lane decisions on Intel's selected helper plans."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import x86_const as reg

from ibot.reference.vector_plan_operands import UniformityRecipe, is_uniform_plan_value, select_vector_operand
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_mask_operand import GET_VALUE, PREHEADER_MAPPING, MaskOperandTrace, value_table
from .audit_intel_x86_shortening import RETURN


SET_VECTOR, SET_SCALAR, IS_UNIFORM = 0x276cf0, 0x276e90, 0x27c260
SELECTED_LANE = 0x2766e4
RANGES = {
    "packed_part_then_first_lane_then_part_zero": (GET_VALUE, 0x27662d),
    "single_lane_or_select_broadcast_or_assembly": (0x27662d, SELECTED_LANE),
    "request_first_scalar_lane_directly": (0x27688f, 0x2768b3),
    "get_underlying_scalar_for_an_external_value": (0x2768c0, 0x2768f7),
    "choose_scalar_broadcast_or_insert_each_lane": (0x276759, 0x27688f),
    "inspect_scalar_part_and_lane_presence": (0x276c20, SET_VECTOR),
    "write_back_to_selected_packed_part": (0x276e56, 0x276e8b),
}


def read_definitions(probe, value):
    pending, definitions = [value], {}
    while pending:
        key = pending.pop()
        if key in definitions:
            continue
        recipe, = probe.get(key + 0x30, "Q")
        if recipe:
            kind, = probe.get(recipe + 8, "B")
            opcode = probe.get(recipe + 0xb0, "B")[0] if kind == 3 else 0
            replicated = bool(probe.get(recipe + 0xb0, "B")[0]) if kind == 7 else False
            operands = tuple(probe.pointer_vector(recipe + 0x20)) if kind == 14 else ()
            definitions[key] = UniformityRecipe(kind, opcode, replicated, operands)
            pending.extend(operands)
        else:
            definitions[key] = None
    return definitions


class OperandComparison:
    def __init__(self, image):
        self.trace = MaskOperandTrace(image)
        self.p = self.trace.probe

    def call(self, rva, *arguments, stop=RETURN):
        p, vm = self.p, self.p.machine
        saved = vm.context_save()
        try:
            p.put(self.stack, "Q", RETURN)
            p.put(self.stack + 0x28, "Q", arguments[4] if len(arguments) == 5 else 0)
            vm.reg_write(reg.UC_X86_REG_RSP, self.stack)
            for rn, arg in zip((reg.UC_X86_REG_RCX, reg.UC_X86_REG_RDX, reg.UC_X86_REG_R8, reg.UC_X86_REG_R9), arguments[:4]):
                vm.reg_write(rn, arg)
            vm.emu_start(rva, stop, count=100_000)
            assert vm.reg_read(reg.UC_X86_REG_RIP) == stop
            if stop == SELECTED_LANE:
                broadcast, = p.get(vm.reg_read(reg.UC_X86_REG_RBP) + 0x7f, "I")
                return vm.reg_read(reg.UC_X86_REG_RSI), vm.reg_read(reg.UC_X86_REG_R14), bool(broadcast)
            if stop == PREHEADER_MAPPING:
                return p.get(vm.reg_read(reg.UC_X86_REG_R8), "2Q")
            return vm.reg_read(reg.UC_X86_REG_RAX)
        finally:
            vm.context_restore(saved)

    def banks(self, key):
        p, state = self.p, self.state
        vectors = value_table(p, state, 0x20, 40)
        scalars = value_table(p, state, 0x38, 120)
        packed, scalar = {}, {}
        if key in vectors:
            slots, n = p.get(vectors[key] + 8, "QI")
            packed = {i: v for i, v in enumerate(p.get(slots, f"{n}Q")) if v}
        if key in scalars:
            start, parts = p.get(scalars[key] + 8, "QI")
            for part in range(parts):
                lanes, n = p.get(start + 48 * part, "QI")
                if n:
                    scalar.update(((part, i), v) for i, v in enumerate(p.get(lanes, f"{n}Q")) if v)
        return packed, scalar

    def query(self, key, part, label):
        p = self.p
        packed, scalar = self.banks(key)
        underlying, recipe = p.get(key + 0x28, "2Q")
        width, scalable = p.get(self.state, "IB")
        uniform = is_uniform_plan_value(key, read_definitions(p, key))
        assert uniform == bool(self.call(IS_UNIFORM, key) & 255)
        pick = select_vector_operand(part, packed, scalar, width=width, scalable=bool(scalable), uniform=uniform, underlying=underlying)
        operation = pick.operation
        if operation == "broadcast_underlying":
            block, target = self.call(GET_VALUE, self.state, key, part, 0, stop=PREHEADER_MAPPING)
            assert not recipe and block == self.p.get(self.trace.trace.plan, "Q")[0]
            assert p.read_string(block + 0x10) == "vector.ph" and target in p.pointer_vector(p.clone + 0x3e0)
        elif operation in ("broadcast_scalar", "assemble_lanes"):
            first, anchor, broadcast = self.call(GET_VALUE, self.state, key, part, 0, stop=SELECTED_LANE)
            assert first == pick.value and anchor == scalar[pick.part, pick.anchor_lane]
            assert broadcast == (operation == "broadcast_scalar")
        else:
            actual = self.call(GET_VALUE, self.state, key, part, 0)
            assert actual == pick.value
            if operation.startswith("cache_"):
                packed[pick.part] = pick.value
        assert self.banks(key) == (packed, scalar)
        self.log.append((label, part, width, bool(scalable), operation, pick.part, pick.anchor_lane))

    def put_scalar(self, key, part, lane, value):
        self.p.put(self.iteration, "2IB", part, lane, 0)
        self.call(SET_SCALAR, self.state, key, value, self.iteration)
        assert self.banks(key)[1][part, lane] == value

    def forced(self, key, part, expected):
        before = self.banks(key)
        assert self.call(GET_VALUE, self.state, key, part, 1) == expected
        assert self.banks(key) == before
        self.forced_queries += 1

    def start(self, loads, condition, taken_exit):
        p, t = self.p, self.trace.trace
        t.inspect(loads, condition, taken_exit)
        self.state = p.machine.reg_read(reg.UC_X86_REG_RCX)
        key = p.machine.reg_read(reg.UC_X86_REG_RDX)
        assert p.get(self.state, "IB3xI") == (8, 0, 1)
        self.stack = p.reserve(0x2400) + 0x1808
        self.iteration = self.stack + 0x280
        self.log, self.forced_queries = [], 0
        return key

    def inspect(self, loads, condition, taken_exit):
        p, t = self.p, self.trace.trace
        key = self.start(loads, condition, taken_exit)
        underlying, definition = p.get(key + 0x28, "2Q")
        assert underlying and not definition
        packed_keys = [r + 0x70 for b in (1, 2) for r in t.initial[b] if p.get(r + 8, "B") == (36,)]
        packed_values = [self.banks(k)[0][0] for k in packed_keys]
        scalar_keys = sorted(value_table(p, self.state, 0x38, 120))
        lanes = [self.banks(k)[1][0, 0] for k in scalar_keys]
        assert len(set(lanes)) >= 2 and len(set(packed_values)) == len(packed_values)
        later = next(r + 0x70 for r in t.initial[3] if p.get(r + 8, "B") == (36,))
        assert self.banks(later) == ({}, {}) and not self.call(IS_UNIFORM, later) & 255
        self.query(key, 0, "selected external comparison")
        self.forced(key, 0, underlying)
        for k in packed_keys:
            self.query(k, 0, "emitted packed load")
        for k, v in zip(scalar_keys, lanes, strict=True):
            self.forced(k, 0, v)

        # Exercise legal part indices using the original setters and values from this plan.
        p.put(self.state + 8, "I", 4)
        for part in (1, 2, 3):
            for k in packed_keys:
                self.query(k, part, "later part reuses emitted load")
            self.forced(key, part, underlying)
        p.put(self.state, "IB", 1, 0)
        self.query(key, 3, "external scalar first requested at part three")
        self.query(key, 1, "cached underlying at part zero")
        self.call(SET_VECTOR, self.state, later, packed_values[0], 0, 0)
        self.call(SET_VECTOR, self.state, later, packed_values[1], 2, 0)
        self.put_scalar(later, 1, 0, lanes[0])
        self.query(later, 1, "requested scalar before earlier packed part")
        self.put_scalar(later, 1, 0, lanes[1])
        self.query(later, 1, "existing packed part before updated scalar")
        self.forced(later, 1, lanes[1])
        self.query(later, 2, "distinct packed part two")
        self.query(later, 3, "both entries missing at requested part")
        self.put_scalar(later, 3, 0, lanes[0])
        p.put(self.state, "IB", 8, 0)
        self.query(later, 3, "only first lane present")
        for lane in range(1, 8):
            self.put_scalar(later, 3, lane, lanes[lane % len(lanes)])
        self.query(later, 3, "all eight scalar lanes present")
        self.put_scalar(key, 2, 0, underlying)
        self.put_scalar(key, 2, 7, underlying)
        self.query(key, 2, "uniform comparison has first and last lanes")
        p.put(self.state, "IB", 1, 1)
        self.query(later, 3, "scalable minimum one")
        self.query(key, 2, "uniform scalable minimum one")
        p.put(self.state, "IB", 1, 0)
        self.query(later, 3, "fixed one")
        # The probe has selected the materialization operations without changing the generated body.
        assert not p.publications and p.get(p.body_slot, "Q") == (p.output_before,)
        return self.log, self.forced_queries


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    instructions, spans = observe_instruction_ranges(dll, image, RANGES)
    for site, operands in ((0x2765b7, "r12d, ebx"), (0x2765f6, hex(SET_VECTOR)), (0x276666, hex(SET_VECTOR)),
                           (0x276673, hex(IS_UNIFORM)), (0x2766dc, "0x2768c0"), (0x276823, "0x27d160")):
        assert instructions[site].op_str == operands
    probe, totals, digest = OperandComparison(image), Counter(), hashlib.sha256()
    selections, examples = Counter(), {}
    for loads, condition, taken in product((1, 6, 10), (4, 5), (False, True)):
        log, forced = probe.inspect(loads, condition, taken)
        totals.update(selected_plans=1, vector_queries=len(log), direct_scalar_queries=forced)
        selections.update(row[4] for row in log)
        digest.update(json.dumps((loads, condition, taken, log, forced)).encode() + b"\n")
        for label, part, width, scalable, operation, used, anchor in log:
            examples.setdefault(label, dict(requested_part=part, used_part=used, width=width, scalable=scalable,
                                            operation=operation, anchor_lane=anchor))
    return dict(sha256=REFERENCE_SHA256, ranges=spans, totals=dict(totals), operations=dict(selections),
                comparisons_sha256=digest.hexdigest(), examples=examples,
                scope=["selected eight-lane helper plans with their native packed loads, scalar lanes and original comparison",
                       "additional width and unroll controls reuse the native cache setters and existing plan values",
                       "wide scalar controls end at lane selection, and external broadcasts at the mapped preheader"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
