"""Trace imported x86 comparisons, VPlan count comparisons and typed LLVM comparisons."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.vector_masks import (
    branch_condition_for_integer_predicate, integer_compare_immediate, integer_compare_register_opcode,
)
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_vectorizer_broadcast import CREATE_VECTOR_TYPE, GET_VALUE, NativeIR, SCALARS
from .audit_intel_vectorizer_compare_placement import MachineComparison, PREDICATES
from .audit_intel_vectorizer_comparison_import import MARK, REGISTER_RECIPE
from .audit_intel_vectorizer_initial_plan import COUNT_ACCEPTED
from .audit_intel_vectorizer_integer_builders import PACKED_COMPARE
from .audit_intel_vectorizer_integer_masks import COMPARE_CALL, IntegerMaskProbe
from .audit_intel_vectorizer_integer_predicates import branch_bytes
from .audit_intel_vectorizer_mask_operand import value_table
from .audit_intel_vectorizer_plan_emission import DISPATCH, MASK_INPUT
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import VTABLE


TYPED_TABLE, TYPED_EXECUTE, TYPED_GENERATE = 0x1753500, 0x541A20, 0x53FFA0
TYPED_CMP_CTOR, TYPED_INSTRUCTION_CTOR = 0x5418C0, 0x278200
TYPED_GENERATE_CALL, TYPED_CMP_CALL, CREATE_ICMP = 0x541ED5, 0x540315, 0x538450
CMP_RECIPE_FACTORY = 0x33B380
COUNT_CMP_CALL, COUNT_CMP_DONE = 0x84560A, 0x84560F
MACHINE_CONTROL_TABLE, MACHINE_CONTROL_EXECUTE, MACHINE_CONTROL_GENERATE = 0x1B6E798, 0x83F870, 0x83EDD0
MACHINE_GENERATE_CALL, MACHINE_CMP_CALL, MACHINE_CMP_WORKER = 0x83F91C, 0x83F447, 0x843A60
APPEND_MACHINE_CMP, TEST_BRANCH_PREDICATE, BRANCH_CC = 0x843BF6, 0x83EFF4, 0x83EFFA
X86_REGISTER_CMP_CALL, X86_REGISTER_CMP, X86_COMPARE_WIDTH = 0x843BD4, 0x3A4180, 0x3A41DB
X86_BRANCH_CONDITION, X86_BRANCH_CONDITION_TABLE = 0x3A3FA0, 0x3A3FFC
MACHINE_WIDEN_TABLE, MACHINE_WIDEN_EXECUTE = 0x1B6E818, 0x841D70
LIVE_IN = 0x27B9B0
ICMP, NOT, BRANCH_ON_COUNT, BRANCH_ON_COND = 53, 70, 78, 79
LLVM_SOURCE = {
    "tag": "llvmorg-19.1.7",
    "commit": "cd708029e0b2869e80abe31ddb175f7c35361f90",
    "VPInstruction_compare_constructor": "llvm/lib/Transforms/Vectorize/VPlanRecipes.cpp#L330-L337",
    "VPInstruction_generatePerPart": "llvm/lib/Transforms/Vectorize/VPlanRecipes.cpp#L382-L405",
    "VPInstruction_execute": "llvm/lib/Transforms/Vectorize/VPlanRecipes.cpp#L702-L744",
    "VPlan_createInitialVPlan": "llvm/lib/Transforms/Vectorize/VPlan.cpp#L875-L912",
    "VPBasicBlock_executeRecipes": "llvm/lib/Transforms/Vectorize/VPlan.cpp#L537-L545",
    "IRBuilderBase_CreateCmp": "llvm/include/llvm/IR/IRBuilder.h#L2371-L2375",
    "Instruction_ICmp": "llvm/include/llvm/IR/Instruction.def#L205-L207",
}
RANGES = {
    "plan_recipe_execution": (0x27917D, 0x2791B0),
    "imported_x86_recipe_constructor": (0x33C7D3, 0x33C810),
    "imported_x86_comparison_opcode_selection": (0x842DB0, 0x842DE8),
    "typed_icmp_constructor": (0x541998, 0x5419CD),
    "typed_per_part_virtual_call": (0x541EC9, 0x541EE0),
    "typed_opcode_jump_table_access": (0x540179, 0x54018F),
    "typed_icmp_recipe_lowering": (0x54028C, 0x54031F),
    "middle_block_comparison_and_branch": (0x8455A3, 0x845654),
    "use_machine_vtable_after_comparison_construction": (0x33B401, 0x33B432),
    "machine_per_part_virtual_call": (0x83F910, 0x83F91F),
    "machine_control_opcode_switch": (0x83EEB8, 0x83EEF0),
    "machine_icmp_recipe_lowering": (0x83F42B, 0x83F451),
    "call_x86_register_compare_builder": (0x843B87, 0x843BD7),
    "select_x86_comparison_for_64_bits": (0x3A41BC, 0x3A4207),
    "select_x86_comparison_for_32_bits": (0x3A4275, 0x3A42B1),
    "append_machine_count_comparison": (0x843BD7, 0x843BFB),
    "machine_conditional_branch_selector": (0x83EFBE, 0x83EFFA),
    "x86_conditions_for_integer_predicates": (X86_BRANCH_CONDITION, X86_BRANCH_CONDITION_TABLE),
}


def observe(path, image):
    rows, ranges = observe_instruction_ranges(path, image, RANGES)
    virtual_slots = {
        "typed_ir_recipe": (TYPED_TABLE, TYPED_EXECUTE, TYPED_GENERATE),
        "machine_control_recipe": (MACHINE_CONTROL_TABLE, MACHINE_CONTROL_EXECUTE, MACHINE_CONTROL_GENERATE),
        "imported_x86_recipe": (MACHINE_WIDEN_TABLE, MACHINE_WIDEN_EXECUTE, None),
    }
    base = image.OPTIONAL_HEADER.ImageBase
    for table, execute, generate in virtual_slots.values():
        assert image.get_qword_at_rva(table + 0x10) == base + execute
        if generate is not None:
            assert image.get_qword_at_rva(table + 0x20) == base + generate
    for slot, method in ((0x1A8, X86_BRANCH_CONDITION), (0x1C0, X86_REGISTER_CMP), (0x328, PACKED_COMPARE)):
        assert image.get_qword_at_rva(VTABLE + slot) == base + method
    for site, target in ((0x33C7E2, MACHINE_WIDEN_TABLE), (0x5419B5, TYPED_TABLE),
                         (0x33B428, MACHINE_CONTROL_TABLE), (0x8455D6, 0x1EE01B0)):
        assert rows[site].mnemonic == "lea" and rip_target(rows[site], 1) == target
    assert image.get_string_at_rva(0x1EE01B0) == b"cmp.n"
    assert image.get_dword_at_rva(0x5416B8) == 0x54028C
    for site, mnemonic, operands in (
        (DISPATCH, "call", "qword ptr [rax + 0x10]"),
        (COMPARE_CALL, "call", "qword ptr [rax + 0x328]"),
        (0x540180, "lea", "eax, [rcx - 0x35]"),
        (0x5402E9, "cmp", "edx, 0xf"),
        (0x5402EC, "ja", "0x54030d"),
        (0x540303, "call", "0x54a920"),
        (TYPED_CMP_CALL, "call", hex(CREATE_ICMP)),
        (TYPED_GENERATE_CALL, "call", "qword ptr [rax + 0x20]"),
        (COUNT_CMP_CALL, "call", hex(CMP_RECIPE_FACTORY)),
        (0x8455BB, "mov", "edx, 0x20"),
        (0x845639, "mov", "edx, 0x4f"),
        (0x33B41B, "mov", "edx, 0x35"),
        (0x33B423, "call", hex(TYPED_CMP_CTOR)),
        (MACHINE_GENERATE_CALL, "call", "qword ptr [rax + 0x20]"),
        (0x83EEC3, "sub", "eax, 0x35"),
        (0x83EEC6, "je", "0x83f42b"),
        (MACHINE_CMP_CALL, "call", hex(MACHINE_CMP_WORKER)),
        (0x843BAA, "mov", "r10, qword ptr [rax + 0x1c0]"),
        (X86_REGISTER_CMP_CALL, "call", "r10"),
        (X86_COMPARE_WIDTH, "cmp", "rax, 0x40"),
        (0x3A41FF, "mov", "qword ptr [rbp - 0x40], 0x4ff"),
        (0x3A4289, "cmp", "rax, 0x20"),
        (0x3A42A9, "mov", "qword ptr [rbp - 0x20], 0x4f6"),
        (APPEND_MACHINE_CMP, "call", "0x830bc0"),
        (TEST_BRANCH_PREDICATE, "call", "qword ptr [rbx + 0x1a8]"),
        (0x3A3FA3, "cmp", "edx, 9"),
        (0x3A3FA6, "ja", "0x3a3ff9"),
        (0x3A3FF9, "xor", "eax, eax"),
    ):
        assert (rows[site].mnemonic, rows[site].op_str) == (mnemonic, operands), hex(site)
    conditions = {}
    for predicate in range(32, 42):
        target = image.get_dword_at_rva(X86_BRANCH_CONDITION_TABLE + 4 * (predicate - 32))
        entry = rows[target]
        assert entry.mnemonic == "mov" and entry.reg_name(entry.operands[0].reg) == "eax"
        assert rows[target + entry.size].mnemonic == "ret"
        conditions[predicate] = entry.operands[1].imm
        assert conditions[predicate] == branch_condition_for_integer_predicate(predicate)
    return dict(ranges=ranges, dispatch_vtables={
        role: dict(vtable=hex(table), execute=hex(execute), generate_per_part=hex(generate) if generate is not None else None)
        for role, (table, execute, generate) in virtual_slots.items()
    }, x86_packed_comparison_selector=hex(PACKED_COMPARE), x86_register_comparison_builder=hex(X86_REGISTER_CMP),
                x86_integer_branch_conditions=conditions)


class MachineTrace:
    def __init__(self, probe):
        self.probe = probe
        self.clear()
        for site in (MARK, REGISTER_RECIPE, DISPATCH, COMPARE_CALL, MASK_INPUT,
                     COUNT_CMP_CALL, COUNT_CMP_DONE, MACHINE_GENERATE_CALL, MACHINE_CMP_CALL,
                     MACHINE_CMP_WORKER, X86_COMPARE_WIDTH, APPEND_MACHINE_CMP, TEST_BRANCH_PREDICATE, BRANCH_CC,
                     TYPED_EXECUTE, TYPED_GENERATE, TYPED_CMP_CALL, CREATE_ICMP):
            probe.machine.hook_add(UC_HOOK_CODE, self.observe, begin=site, end=site)

    def clear(self):
        self.marked, self.imported = set(), {}
        self.sites, self.middle = Counter(), {}
        self.pending_count_inputs = ()
        self.pending_count_recipe = None
        self.pending_branch = None
        self.mask = None
        self.prepared = ()

    def observe(self, machine, site, size, data):
        p, reg = self.probe, machine.reg_read
        this, state = reg(x86.UC_X86_REG_RCX), reg(x86.UC_X86_REG_RDX)
        self.sites[site] += 1
        if site == MARK:
            self.marked.add(reg(x86.UC_X86_REG_R13))
        elif site == REGISTER_RECIPE:
            self.imported[reg(x86.UC_X86_REG_R15)] = reg(x86.UC_X86_REG_R14)
        elif site == MASK_INPUT and self.mask is None:
            self.mask = self.mask_source(this, state)
        elif site == COUNT_CMP_CALL:
            assert state == 32 and not self.pending_count_inputs
            self.pending_count_inputs = (reg(x86.UC_X86_REG_R8), reg(x86.UC_X86_REG_R9))
            plan, = p.get(reg(x86.UC_X86_REG_R12), "Q")
            assert self.pending_count_inputs == (p.get(plan + 0x98, "Q")[0], plan + 0xA8)
        elif site == COUNT_CMP_DONE:
            recipe = reg(x86.UC_X86_REG_RAX) - 0x70
            block, = p.get(recipe + 0x60, "Q")
            assert p.get(recipe, "Q") == (MACHINE_CONTROL_TABLE,)
            assert p.get(recipe + 8, "B") == (3,) and p.get(recipe + 0xAC, "IB") == (32, ICMP)
            assert p.pointer_vector(recipe + 0x20) == self.pending_count_inputs
            assert p.read_string(block + 0x10) == "middle.block" and p.read_string(recipe + 0xB8) == "cmp.n"
            self.middle[recipe] = dict(name="cmp.n", predicate=32, kind=3, opcode=ICMP, block="middle.block",
                                       inputs=["trip_count", "vector_trip_count"], execute=None, per_part=None,
                                       comparison_worker=None, compare_width=None, compare_opcode=None, branch_condition=None)
            self.pending_count_inputs = ()
        elif site == DISPATCH:
            if this in self.middle:
                assert p.get(reg(x86.UC_X86_REG_RAX) + 0x10, "Q") == (MACHINE_CONTROL_EXECUTE,)
                self.middle[this]["execute"] = hex(MACHINE_CONTROL_EXECUTE)
            elif p.get(this, "Q") == (MACHINE_CONTROL_TABLE,) and p.get(this + 0xB0, "B") == (BRANCH_ON_COND,):
                condition, = p.pointer_vector(this + 0x20)
                if condition - 0x70 in self.middle:
                    self.pending_branch = condition - 0x70
        elif site == MACHINE_GENERATE_CALL and this in self.middle:
            assert p.get(reg(x86.UC_X86_REG_RAX) + 0x20, "Q") == (MACHINE_CONTROL_GENERATE,)
            self.middle[this]["per_part"] = hex(MACHINE_CONTROL_GENERATE)
        elif site == MACHINE_CMP_WORKER:
            recipe = reg(x86.UC_X86_REG_R8)
            assert p.get(recipe + 0xB0, "B")[0] in (ICMP, BRANCH_ON_COUNT)
            if recipe in self.middle:
                assert p.get(reg(x86.UC_X86_REG_RSP), "Q") == (MACHINE_CMP_CALL + 5,)
                assert state == 0 and reg(x86.UC_X86_REG_R9) & 255 == 1
                self.middle[recipe]["comparison_worker"] = hex(site)
                self.pending_count_recipe = recipe
        elif site == X86_COMPARE_WIDTH and self.pending_count_recipe is not None:
            self.middle[self.pending_count_recipe]["compare_width"] = reg(x86.UC_X86_REG_RAX)
        elif site == APPEND_MACHINE_CMP and self.pending_count_recipe is not None:
            start, end = p.get(reg(x86.UC_X86_REG_R8), "2Q")
            assert end == start + 32
            opcode, _, _, _ = p.instruction(start)
            item = self.middle[self.pending_count_recipe]
            assert opcode == integer_compare_register_opcode(item["compare_width"])
            item["compare_opcode"] = opcode
            self.pending_count_recipe = None
        elif site == TEST_BRANCH_PREDICATE and self.pending_branch is not None:
            assert reg(x86.UC_X86_REG_EDX) == self.middle[self.pending_branch]["predicate"]
        elif site == BRANCH_CC and self.pending_branch is not None:
            condition = reg(x86.UC_X86_REG_EAX)
            item = self.middle[self.pending_branch]
            assert condition == branch_condition_for_integer_predicate(item["predicate"])
            item["branch_condition"] = condition
            self.pending_branch = None

    def mask_source(self, state, key):
        p = self.probe
        assert p.get(state, "IB3xI") == (8, 0, 1)
        underlying, recipe = p.get(key + 0x28, "2Q")
        if recipe:
            origin, = p.get(recipe + 0xA8, "Q")
            assert p.get(recipe + 8, "B") == (36,)
            assert p.get(recipe, "Q") == (MACHINE_WIDEN_TABLE,)
            assert p.get(MACHINE_WIDEN_TABLE + 0x10, "Q") == (MACHINE_WIDEN_EXECUTE,)
            assert not underlying and self.imported[origin] == recipe and origin not in self.marked
        else:
            origin = underlying
            assert origin in self.marked and origin not in self.imported
            assert key not in value_table(p, state, 0x20, 40) and key not in value_table(p, state, 0x38, 120)
        decoded, = p.get(origin + 0x38, "Q")
        header = p.pointer_vector(p.clone + 0x3E0)[1]
        lifted = p.read_tree(p.get(p.module, "Q")[0])[p.clone]
        lifted_header = p.read_tree(p.get(lifted, "Q")[0])[header]
        nodes = p.read_vector(lifted_header + 0x10)
        assert nodes[-2] == origin
        opcode = p.opcode_name(p.get(decoded, "I")[0])
        if opcode in ("CMP32rr", "CMP64rr"):
            inputs = [p.get(slot, "Q")[0] for slot in p.operand_slots(origin)]
            assert len(set(inputs)) == 2 and [value in nodes for value in inputs] == [p.local] * 2
        self.prepared = p.read_block_code(header)[-3:]
        return dict(opcode=opcode, marked=origin in self.marked,
                    imported_recipe=36 if recipe else None, compare_execute=hex(MACHINE_WIDEN_EXECUTE) if recipe else None,
                    consumer=hex(MACHINE_CONTROL_GENERATE), lookup_call=hex(MASK_INPUT))

    def no_typed_dispatch(self):
        assert not {TYPED_EXECUTE, TYPED_GENERATE, TYPED_CMP_CALL, CREATE_ICMP}.intersection(self.sites)


class MatchedComparison(IntegerMaskProbe):
    explicit = False

    def prepare_source(self, shape, flags, condition, taken_exit):
        super().prepare_source(shape, flags, condition, taken_exit)
        if self.explicit:
            header = self.pointer_vector(self.helper + 0x3E0)[0]
            rows = self.read_block_code(header)
            cmp = integer_compare_immediate(32, self.register_ids["ECX"], 0)
            self.write_block_code(header, (*rows[:-1], Row(cmp.opcode, 0, cmp.operands), rows[-1]), 0)
            self.source_helper = self.source_graph(self.helper)


def external_mask(probe, trace, condition):
    trace.clear()
    gate = probe.run("head_6", "branch_and_returns", condition, False)
    assert gate["outcome"] == "count_accepted" and not probe.supply_type and not probe.fixture_relinks
    probe.continuing = True
    try:
        probe.machine.ctl_flush_tb()
        probe.advance(COUNT_ACCEPTED, MASK_INPUT)
        reg = probe.machine.reg_read
        assert reg(x86.UC_X86_REG_RIP) == MASK_INPUT and not probe.publications
        result = trace.mask_source(reg(x86.UC_X86_REG_RCX), reg(x86.UC_X86_REG_RDX))
    finally:
        probe.continuing = False
    trace.no_typed_dispatch()
    assert trace.sites[COMPARE_CALL] == 0 and result["imported_recipe"] is None
    return result


def machine_cases(image):
    probe, encoder = MatchedComparison(image), EmissionProbe(image)
    trace = MachineTrace(probe)
    matched, standalone = [], []
    for (form, immediate), local in product((("ADD32ri8", 1), ("AND32ri", 7)), (False, True)):
        probe.explicit = False
        trace.clear()
        probe.complete(form, immediate, 4, local)
        trace.no_typed_dispatch()
        assert trace.sites[COMPARE_CALL] == 1 and probe.compare_calls == [(32, 256)]
        assert trace.mask["opcode"] == "CMP32ri" and trace.mask["imported_recipe"] == 36
        assert probe.recipe_rows["CMP32ri"][-1].opcode == "VPCMPEQDYrr"
        middle = list(trace.middle.values())
        assert len(middle) == trace.sites[MACHINE_CMP_CALL] == 2
        assert {item["compare_width"] for item in middle} == {32, 64}
        for item in middle:
            assert item["per_part"] and item["comparison_worker"] and item["compare_opcode"] and item["branch_condition"] == 4
        prepared = branch_bytes(probe, encoder, trace.prepared)
        inserted = trace.mask
        probe.explicit = True
        external = external_mask(probe, trace, 4)
        assert prepared == branch_bytes(probe, encoder, trace.prepared)
        assert external["opcode"] == "CMP32ri"
        matched.append(dict(producer=form, immediate=immediate, local_register_source=local,
                            prepared_branch_bytes=prepared, planner_inserted=inserted, preexisting=external,
                            packed_selector=[32, 256], packed_opcode="VPCMPEQDYrr", helper_published=True,
                            count_comparisons=middle))
    for local in (False, True):
        probe = MachineComparison(image, local)
        trace = MachineTrace(probe)
        for bits, condition in product((32, 64), (4, 5)):
            probe.bits, probe.write_flags = bits, 3
            probe.flag_value, probe.pending, probe.native_queries = 0, None, 0
            source = external_mask(probe, trace, condition)
            assert source["opcode"] == f"CMP{bits}rr"
            standalone.append(dict(bits=bits, condition=condition, local_register_sources=local, **source))
    return dict(matched=matched, standalone=standalone)


def typed_cases(image):
    p, events = NativeIR(image), []

    def record(vm, address, size, data):
        events.append(address - p.base)

    execution = (TYPED_EXECUTE, TYPED_GENERATE_CALL, TYPED_GENERATE, TYPED_CMP_CALL, CREATE_ICMP)
    for site in execution:
        p.vm.hook_add(UC_HOOK_CODE, record, begin=p.base + site, end=p.base + site)
    results = []
    for bits, width, (predicate, name) in product((32, 64), (1, 8), enumerate(PREDICATES, 32)):
        ty = p.call(SCALARS[f"i{bits}"][1], p.context)
        args, preheader, body, branch, ret, builder = p.function((ty, ty))
        state = p.plan(width, False, builder, preheader)
        # Give the IR plan room for the live-in map used by the native constructor.
        plan = p.reserve(0x210)
        old_plan, = p.get(state + 0x280, "Q")
        p.put(plan, "Q", p.get(old_plan, "Q")[0])
        p.put(state + 0x280, "Q", plan)
        keys = tuple(p.call(LIVE_IN, plan, arg) for arg in args)
        recipe, no_debug = p.reserve(0xD8), p.reserve(8)
        assert p.call(TYPED_CMP_CTOR, recipe, ICMP, predicate, *keys, no_debug, p.empty_name) == recipe
        table, = p.get(recipe, "Q")
        assert table == p.base + TYPED_TABLE and p.get(recipe + 0xAC, "IB") == (predicate, ICMP)
        # A VPlan Not user needs every lane of the comparison.
        user, operands, item = p.reserve(0xD8), p.reserve(16), p.reserve(8)
        p.put(item, "Q", recipe + 0x70)
        p.put(operands, "2Q", item, 1)
        assert p.call(TYPED_INSTRUCTION_CTOR, user, NOT, operands, no_debug, p.empty_name) == user
        execute, = p.get(table + 0x10, "Q")
        assert execute == p.base + TYPED_EXECUTE
        events.clear()
        p.call(execute - p.base, recipe, state)
        result = p.call(GET_VALUE, state, recipe + 0x70, 0, 0)
        assert tuple(events) == execution and p.get(result, "BBH") == (82, 0, predicate)
        expected_type = p.call(SCALARS["i1"][1], p.context)
        if width != 1:
            expected_type = p.call(CREATE_VECTOR_TYPE, expected_type, width)
        assert p.get(result + 8, "Q") == (expected_type,) and p.rows(body) == (result, ret)
        if width == 1:
            assert p.operands(result) == args and p.rows(preheader) == (branch,)
        else:
            ins_a, vec_a, ins_b, vec_b, terminator = p.rows(preheader)
            assert p.operands(result) == (vec_a, vec_b) and terminator == branch
            for arg, ins, vec in zip(args, (ins_a, ins_b), (vec_a, vec_b), strict=True):
                assert p.operands(ins)[1] == arg and p.operands(vec)[0] == ins and p.mask(vec) == (0,) * width
        results.append(dict(bits=bits, width=width, predicate=name, preheader_broadcasts=0 if width == 1 else 2))
    return dict(dispatch_order=[hex(site) for site in execution], cases=results)


def audit(dll):
    raw = dll.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=raw, fast_load=True)
    return dict(sha256=REFERENCE_SHA256, upstream=LLVM_SOURCE, **observe(dll, image), **machine_cases(image),
                typed=typed_cases(image),
                scope="Successful generated helper and caller fixtures reach publication. External x86 comparisons "
                "are observed at the operand lookup call. Typed controls execute LLVM recipes in original builders.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
