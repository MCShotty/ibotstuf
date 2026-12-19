"""Follow a two-return floating-point helper through the original vectorizer and caller."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from ibot.reference.vector_masks import compare_immediate, complement_mask, join_masks
from ibot.reference.vector_opcodes import lookup_packed_opcode
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_caller_emission import CALL_LOCATIONS
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_driver_lowering import ADVANCE
from .audit_intel_vectorizer_final_helper import SCANNED_CALLS
from .audit_intel_vectorizer_helper_registration import NESTED_RETURN, SCAFFOLD_RETURN
from .audit_intel_vectorizer_initial_plan import COUNT_ACCEPTED, HelperPlanProbe, element_count
from .audit_intel_vectorizer_mask_builders import COMPLEMENT, JOIN, RANGES as MASK_RANGES
from .audit_intel_vectorizer_mask_operand import value_table
from .audit_intel_vectorizer_plan_emission import DISPATCH, EMIT, MASK_INPUT
from .audit_intel_vectorizer_relocated_calls import row_symbol
from .audit_intel_x86_shortening import MASK64, RETURN, VTABLE, map_ranges


SELECT_PREDICATE, PREDICATE_CALL, PREDICATE_RETURN = 0x3A7290, 0x842FED, 0x842FF3
MASK_RESOLVED, SAVE_METHOD = 0x83F2D0, 0x3A64A0
RANGES = {
    "read_lifted_selector_and_request_predicate": (0x842FD1, 0x843001),
    "map_selector_to_packed_immediate": (SELECT_PREDICATE, 0x3A72A5),
    "get_operand_for_complement": (0x83F2B0, 0x83F2D6),
    "request_x86_save_operand": (0x3A53E7, 0x3A53FA),
    "build_x86_save_operand": (SAVE_METHOD, 0x3A6514),
    "publish_after_late_lowering": (0x346CCA, 0x346CF3),
}
METHODS = {0x320: SELECT_PREDICATE, 0x288: COMPLEMENT, 0x298: JOIN, 0x250: SAVE_METHOD}


class FloatHelperProbe(HelperPlanProbe):
    shapes = {**HelperPlanProbe.shapes, "head_2": ((2, 7, 7), *HelperPlanProbe.shapes["head_6"][1:])}

    def __init__(self, image):
        super().__init__(image)
        initialize_terminal_trap(self, image)
        ranges = (*RANGES.values(), MASK_RANGES["build_the_x86_complement"], MASK_RANGES["build_the_x86_join"])
        map_ranges(self.machine, image, ranges, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for slot, target in METHODS.items():
            assert image.get_qword_at_rva(VTABLE + slot) == image.OPTIONAL_HEADER.ImageBase + target
            self.put(VTABLE + slot, "Q", target)

    def prepare_source(self, shape, flags, condition, taken_exit):
        super().prepare_source(shape, flags, condition, taken_exit)
        header = self.pointer_vector(self.helper + 0x3E0)[0]
        rows = list(self.read_block_code(header))
        assert rows[0].opcode == rows[1].opcode == "VMOVSSrm"
        assert [r.opcode for r in rows[-2:]] == ["CMP64rr", "JCC_1"]
        rows[1] = rows[1]._replace(operands=((REGISTER, self.register_ids["XMM1"]), *rows[1].operands[1:]))
        rows[-2] = self.row("VUCOMISSrr", rows[-2].location, "XMM0", "XMM1")
        self.write_block_code(header, rows, 0)
        self.source_helper = self.source_graph(self.helper)

    def advance(self, start, end):
        self.machine.ctl_flush_tb()
        self.machine.emu_start(start, end, count=12_000_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == end

    def finish_caller(self):
        self.nested = False
        self.results, self.invalidations, self.materializations = [], [], []
        self.preheader = self.pointer_vector(self.function + 0x3E0)[1]
        self.preheader_predecessors, self.stack_ops = [], []
        self.active_plan, = self.get(self.state + 0x28, "Q")
        self.advance(SCANNED_CALLS, ADVANCE)
        assert self.results == [1] and self.invalidations == [1]
        self.advance(ADVANCE, RETURN)
        callers = self.pointer_vector(self.function + 0x3E0)
        assert len(callers) == 10 and self.visited == [0x500, 0x602] and self.selected == [0x500]
        return callers


class FloatTrace:
    def __init__(self, probe):
        self.probe = probe
        for site in (EMIT, DISPATCH, PREDICATE_CALL, PREDICATE_RETURN, MASK_INPUT, MASK_RESOLVED):
            probe.machine.hook_add(UC_HOOK_CODE, self.observe, begin=site, end=site)

    def observe(self, machine, pc, size, data):
        p, reg = self.probe, machine.reg_read
        if not p.nested:
            return
        if pc == EMIT:
            state = reg(x86.UC_X86_REG_RDX)
            self.width = element_count(p.get(state, "Q")[0]), p.get(state + 8, "I")[0]
        elif pc == DISPATCH:
            recipe = reg(x86.UC_X86_REG_RCX)
            kind, = p.get(recipe + 8, "B")
            if kind == 36:
                origin, = p.get(recipe + 0xA8, "Q")
                raw, = p.get(origin + 0x38, "Q")
                opcode = p.opcode_name(p.get(raw, "I")[0])
                self.widened.append(opcode)
                if opcode == "VUCOMISSrr":
                    self.compare_recipe = recipe
            elif kind == 3:
                self.plan_ops.append(p.get(recipe + 0xB0, "B")[0])
        elif pc == PREDICATE_CALL:
            origin, = p.get(self.compare_recipe + 0xA8, "Q")
            self.selector = reg(x86.UC_X86_REG_RDX)
            assert p.get(origin + 0x170, "Q") == (self.selector,)
        elif pc == PREDICATE_RETURN:
            self.immediate = reg(x86.UC_X86_REG_EAX)
            assert self.immediate == compare_immediate(self.selector)
        elif pc == MASK_INPUT:
            state, key = reg(x86.UC_X86_REG_RCX), reg(x86.UC_X86_REG_RDX)
            assert (reg(x86.UC_X86_REG_R8D), reg(x86.UC_X86_REG_R9D)) == (0, 0)
            assert key == self.compare_recipe + 0x70 and p.get(key + 0x28, "2Q") == (0, self.compare_recipe)
            packed = value_table(p, state, 0x20, 40)
            assert key not in value_table(p, state, 0x38, 120)
            values, parts = p.get(packed[key] + 8, "QI")
            self.value, = p.get(values, "Q")
            assert parts == 1 and p.get(self.value, "B") == (29,)
            self.packed_count = len(packed)
            self.body, = p.get(state + 0x58, "Q")
            start, = p.get(self.body, "Q")
            raw, = p.get(self.value + 0x38, "Q")
            rows = p.read_block_code(self.body)
            index = (raw - start) // 32
            assert raw == start + 32 * index and 0 <= index < len(rows)
            compare = rows[index]
            assert compare.opcode == "VCMPPSYrri"
            self.mask_register, = p.get(self.value + 0x114, "I")
            assert compare.operands[0] == (REGISTER, self.mask_register)
        else:
            assert reg(x86.UC_X86_REG_RAX) == self.value
            self.cache_reads += 1

    def check_body(self, rows, split):
        p = self.probe
        source = [r for _, instructions, _ in p.source_helper for r in instructions if r.opcode == "VMOVSSrm"]
        header, first, second = split
        pair = ["VBROADCASTSSYrm", "VMOVDQUYrr"]
        compare_op = lookup_packed_opcode("VUCOMISSrr", 32, 256)
        assert [r.opcode for r in rows] == [
            *pair * header, compare_op, *pair * first, "VPCMPEQDYrr", "VXORPDYrr", *pair * second,
            "VORPDYrr", "CMP32rr", "JCC_1"]
        moves = [r for r in rows if r.opcode == pair[1]]
        broadcasts = [r for r in rows if r.opcode == pair[0]]
        for scalar, broadcast, move in zip(source, broadcasts, moves, strict=True):
            assert row_symbol(p, scalar) == row_symbol(p, broadcast)
            assert scalar.operands[1:4] == broadcast.operands[1:4] and scalar.operands[5:] == broadcast.operands[5:]
            dest = p.register_ids["YMM1" if scalar.operands[0][1] == p.register_ids["XMM1"] else "YMM0"]
            assert move.operands == ((REGISTER, dest), broadcast.operands[0])
        compare = rows[2 * header]
        register = compare.operands[0][1]
        assert compare.operands == ((REGISTER, register), (REGISTER, p.register_ids["YMM0"]),
                                    (REGISTER, p.register_ids["YMM1"]), (IMMEDIATE, self.immediate))
        mask_rows = [r for r in rows if r.opcode in ("VPCMPEQDYrr", "VXORPDYrr", "VORPDYrr")]
        actual = tuple((r.opcode, tuple(value for kind, value in r.operands if kind == REGISTER)) for r in mask_rows)
        temp, neg, joined = (ids[0] for _, ids in actual)
        assert actual == (*complement_mask(256, neg, register, temp), *join_masks(256, joined, register, neg))
        return dict(compare=register, complement=neg, ones=temp, joined=joined)

    def inspect(self, header, condition, taken_exit):
        p = self.probe
        self.cache_reads, self.compare_recipe, self.value = 0, 0, 0
        self.widened, self.plan_ops = [], []
        p.final_helper, p.cache_hits = 0, 0
        shape = f"head_{header}"
        result = p.run(shape, "branch_and_returns", condition, taken_exit)
        assert result["outcome"] == "count_accepted" and not p.fixture_relinks and not p.supply_type
        p.preheader = p.pointer_vector(p.clone + 0x3E0)[0]
        p.preheader_predecessors, p.stack_ops = [], []
        output_hook = p.machine.hook_add(UC_HOOK_MEM_WRITE, p.body_write, begin=p.body_slot, end=p.body_slot + 7)
        p.continuing = True
        try:
            p.advance(COUNT_ACCEPTED, SCAFFOLD_RETURN)
            split = p.shapes[shape][0]
            virtual = self.check_body(p.read_block_code(self.body), split)
            assert virtual["compare"] == self.mask_register and len(set(virtual.values())) == 4
            assert not p.publications and p.get(p.body_slot, "Q") == (p.output_before,)
            p.advance(SCAFFOLD_RETURN, NESTED_RETURN)
        finally:
            p.continuing = False
            p.machine.hook_del(output_hook)
        blocks = p.pointer_vector(p.clone + 0x3E0)
        assert len(blocks) == 11 and p.publications == [self.body] and blocks[-1] == self.body
        assert p.get(p.body_slot, "Q") == (self.body,)
        assert self.width == (dict(lanes=8, scalable=False), 1)
        assert self.widened == ["VMOVSSrm"] * header + ["VUCOMISSrr"] + ["VMOVSSrm"] * (16 - header)
        assert [v for v in self.plan_ops if v in (29, 70)] == [70, 29]
        assert self.cache_reads == 1 and self.packed_count == sum(split[:2]) + 1
        assert self.selector == {4: 32, 5: 33}[condition]
        body = p.read_block_code(self.body)
        registers = self.check_body(body, split)
        names = {number: name for name, number in p.register_ids.items()}
        physical = {key: names[value] for key, value in registers.items()}
        assert physical == dict(compare="ZMM1", complement="ZMM3", ones="ZMM2", joined="ZMM1")
        assert p.source_graph(p.function) == p.source_caller and p.source_graph(p.helper) == p.source_helper

        p.advance(NESTED_RETURN, SCANNED_CALLS)
        symbol, name = p.registered_symbol(p.final_helper)
        helper_blocks = p.pointer_vector(p.final_helper + 0x3E0)
        dest, = helper_blocks
        final = p.read_block_code(dest)
        assert p.nested_results == [1] and final == (*body[:-2], Row("RET64", 0))
        assert name == "FinalVectorFUNCat0x602" and not p.pointer_vector(dest + 0x28)
        assert p.requests == 1 and p.cache_hits == 2
        assert p.lift_order == [p.helper, p.function, p.clone, p.final_helper]
        original = p.calls(p.source_caller[2][1])
        assert original != symbol
        callers = p.finish_caller()
        scalar_rows, packed_rows = (p.read_block_code(b) for b in (callers[2], callers[-1]))
        assert p.calls(scalar_rows) == original and p.calls(packed_rows) == symbol
        assert p.read_block_code(dest) == final and p.source_graph(p.helper) == p.source_helper
        return dict(source_loads=split, branch_condition=condition, caller_taken_exit=taken_exit,
                    selector=self.selector, immediate=self.immediate, cached_values_at_complement=self.packed_count,
                    virtual_registers=virtual, assigned_aliases=physical,
                    working_body_index=blocks.index(self.body), output_writes=len(p.publications),
                    working_body_rows=len(body), final_helper_rows=len(final), final_opcodes=dict(Counter(r.opcode for r in final)),
                    scalar_call_locations=CALL_LOCATIONS, redirected_call_locations=CALL_LOCATIONS, cache_hits=p.cache_hits)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ins, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert ins[PREDICATE_CALL].op_str == "qword ptr [rax + 0x320]" and ins[0x3A729C].op_str == "eax, 4"
    assert ins[0x3A53F4].op_str == "qword ptr [rax + 0x250]" and ins[0x346CEF].op_str == "qword ptr [r12], rax"
    probe = FloatHelperProbe(image)
    controls = (0, 31, 32, 33, 34, (1 << 32) + 33, MASK64)
    results = [probe.call(SELECT_PREDICATE, ((x86.UC_X86_REG_RDX, v),)) for v in controls]
    assert results == [compare_immediate(v) for v in controls]
    trace = FloatTrace(probe)
    cases = [trace.inspect(h, c, e) for h, c, e in product((2, 6, 10), (4, 5), (False, True))]
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, predicate_controls=list(zip(controls, results)),
                completed_helpers=len(cases), redirected_calls=sum(len(c["redirected_call_locations"]) for c in cases),
                cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
