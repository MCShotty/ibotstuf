"""Trace both source arms, the join and their recipe inputs during Intel's plan import."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_initial_plan import IMPORT_BLOCK, IMPORT_DONE, NEXT_ARM, HelperPlanProbe, PlanTrace


EDGE, EDGE_RETURN = 0x33BFCD, 0x33BFD2
LIVE_IN, UNARY, UNARY_RETURN = 0x34850D, 0x34855A, 0x34855F
JOIN, JOIN_RETURN, STORE_MASK = 0x33C006, 0x33C00B, 0x33C02D
RANGES = {
    "request_the_edge_and_merge_predecessors": (EDGE, 0x33C03F),
    "choose_the_value_by_successor_order": (0x348502, 0x34857C),
    "record_the_edge_value": (0x34857C, 0x3485C0),
    "record_the_original_definition_in_the_plan_input": (0x27BA31, 0x27BA72),
    "copy_the_load_recipe_operand_vector": (0x33A640, 0x33A672),
}


class ArmTrace(PlanTrace):
    def __init__(self, probe):
        super().__init__(probe)
        for site in (EDGE, EDGE_RETURN, LIVE_IN, UNARY, UNARY_RETURN, JOIN, JOIN_RETURN, STORE_MASK):
            probe.machine.hook_add(UC_HOOK_CODE, self.observe_edge, begin=site, end=site)

    def clear(self):
        super().clear()
        self.plan_blocks, self.edge_values, self.block_masks = {}, {}, {}
        self.live_ins, self.unary_ops = [], []
        self.comparison = self.other_arm = self.join_value = 0
        self.join_operands = ()
        self.pending_join = False

    def observe(self, machine, pc, size, data):
        super().observe(machine, pc, size, data)
        if pc == IMPORT_BLOCK:
            self.plan_blocks[self.visits[-1]] = machine.reg_read(x86.UC_X86_REG_R13)

    def observe_edge(self, machine, pc, size, data):
        p, reg = self.probe, machine.reg_read
        if pc == EDGE:
            self.edge = tuple(self.source_blocks.index(reg(r)) for r in (x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8))
        elif pc == EDGE_RETURN:
            assert self.edge not in self.edge_values
            self.edge_values[self.edge] = reg(x86.UC_X86_REG_RAX)
        elif pc == LIVE_IN:
            value, origin = reg(x86.UC_X86_REG_RAX), reg(x86.UC_X86_REG_RBX)
            assert p.allocations[value] == 0x38 and p.get(value + 0x28, "Q") == (origin,)
            raw, = p.get(origin + 0x38, "Q")
            start, end = p.get(self.source_blocks[1], "2Q")
            assert start <= raw < end and (raw - start) % 32 == 0
            assert p.opcode_name(p.get(raw, "I")[0]) == "CMP64rr"
            assert not self.comparison or self.comparison == value
            self.comparison = value
            self.live_ins.append((raw - start) // 32)
        elif pc == UNARY:
            inputs, length = p.get(reg(x86.UC_X86_REG_R8), "2Q")
            assert length == 1 and p.get(inputs, "Q") == (self.comparison,)
            self.unary_ops.append(reg(x86.UC_X86_REG_EDX))
        elif pc == UNARY_RETURN:
            recipe = reg(x86.UC_X86_REG_RAX)
            assert p.allocations[recipe] >= 0xA8 and not self.other_arm
            self.other_arm = recipe + 0x70
        elif pc == JOIN:
            assert not self.pending_join and not self.join_operands
            self.pending_join = True
            self.join_operands = reg(x86.UC_X86_REG_RDX), reg(x86.UC_X86_REG_R8)
        elif pc == JOIN_RETURN:
            if self.pending_join:
                self.join_value = reg(x86.UC_X86_REG_RAX)
                self.pending_join = False
        else:
            index = self.source_blocks.index(reg(x86.UC_X86_REG_R14))
            assert index not in self.block_masks
            self.block_masks[index] = reg(x86.UC_X86_REG_RDI)

    def inspect(self, loads, condition, taken_exit):
        p = self.probe
        self.clear()
        p.plan(self, loads, condition, taken_exit)
        p.machine.ctl_flush_tb()
        p.machine.emu_start(NEXT_ARM, IMPORT_DONE, count=3_000_000)
        assert p.machine.reg_read(x86.UC_X86_REG_RIP) == IMPORT_DONE
        assert self.visits == self.import_order == [1, 2, 3, 4]
        assert len(set(self.plan_blocks.values())) == 4
        assert self.live_ins == [loads, loads] and self.unary_ops == [70]
        assert self.join_operands == (self.comparison, self.other_arm) and not self.pending_join
        values = {self.comparison: "comparison", self.other_arm: "unary_70", self.join_value: "join"}
        assert len(values) == 3 and 0 not in values
        assert self.edge_values == {(1, 2): self.comparison, (1, 3): self.other_arm,
                                    (2, 4): self.comparison, (3, 4): self.other_arm}
        assert self.block_masks == {2: self.comparison, 3: self.other_arm, 4: self.join_value}
        for value, index in ((self.other_arm, 3), (self.join_value, 4)):
            recipe = value - 0x70
            assert p.allocations[recipe] == 0xD8 and p.get(recipe + 0x60, "Q") == (self.plan_blocks[index],)
        blocks = []
        widths, _, _ = p.shapes[f"head_{loads}"]
        for index, block in self.plan_blocks.items():
            recipes = self.recipes(block, mask_names=values)
            linked = [r["source"] for r in recipes if r["source"]]
            expected = [dict(block=index, instruction=i, opcode="VMOVSSrm")
                        for i in range(widths[index - 1] if index <= 3 else 0)]
            assert linked == expected, (index, linked)
            assert all(r["operand_count"] == 3 and not r["mask_operands"] for r in recipes if r["kind"] == 36)
            mask_ops = [(r["instruction_opcode"], r["mask_operands"]) for r in recipes if r["kind"] == 3]
            expected_masks = {3: [(70, [dict(index=0, value="comparison")])],
                              4: [(29, [dict(index=0, value="comparison"), dict(index=1, value="unary_70")])]}
            assert mask_ops == expected_masks.get(index, [])
            blocks.append(dict(source_block=index, recipes=recipes))
        assert p.source_graph(p.function) == p.source_caller and p.source_graph(p.helper) == p.source_helper
        assert p.get(p.body_slot, "Q") == (p.output_before,) and not p.fixture_relinks
        return dict(header_loads=loads, caller_taken_exit=taken_exit, helper_branch_condition=condition,
                    compare_instruction=loads, unary_opcode=self.unary_ops[0], import_order=self.import_order,
                    edge_values=[dict(source=a, target=b, value=values[v]) for (a, b), v in self.edge_values.items()],
                    join_inputs=[values[v] for v in self.join_operands],
                    block_masks={k: values[v] for k, v in self.block_masks.items()}, imported_blocks=blocks)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    for pc, name, operands in ((EDGE, "call", "0x348390"), (JOIN, "call", "0x33b5e0"),
                               (0x348516, "cmp", "qword ptr [rax], r12"),
                               (0x348541, "mov", "edx, 0x46"), (UNARY, "call", "0x33b800"),
                               (0x27BA58, "mov", "qword ptr [rax + 0x28], rdi"),
                               (0x33A640, "mov", "rdx, qword ptr [rdi + 0x20]"),
                               (0x33A649, "mov", "eax, dword ptr [rdi + 0x28]")):
        assert (instructions[pc].mnemonic, instructions[pc].op_str) == (name, operands)
    probe = HelperPlanProbe(image)
    initialize_terminal_trap(probe, image)
    trace = ArmTrace(probe)
    cases = [trace.inspect(loads, condition, taken)
             for loads, condition, taken in product((1, 6, 10), (4, 5), (False, True))]
    count = sum(r["source"] is not None for c in cases for b in c["imported_blocks"] for r in b["recipes"])
    assert count == 192
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, imported_helpers=len(cases), instruction_backed_loads=count,
                source_blocks=sum(len(c["imported_blocks"]) for c in cases), cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
