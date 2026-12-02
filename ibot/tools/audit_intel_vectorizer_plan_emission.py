"""Follow Intel's selected eight-lane helper plan into its x86 instruction builder."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import x86_const as x86

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_initial_plan import HelperPlanProbe, IMPORT_DONE, element_count
from .audit_intel_vectorizer_plan_arms import ArmTrace


ADD_WIDTH, WIDTH_ADDED = 0x33CDB2, 0x33CDB7
TRIAL_RETURN, PLAN_STORED, SELECTED, EMIT = 0x33D008, 0x33D13F, 0x346C9A, 0x33DFA7
DISPATCH, RECIPE_RETURN, MASK_INPUT = 0x2791A1, 0x2791A4, 0x83F2CB
RANGES = {
    "record_each_width_below_the_trial_limit": (0x33CD98, 0x33CDC4),
    "check_the_returned_plan": (TRIAL_RETURN, 0x33D022),
    "transfer_ownership_to_the_candidate_list": (0x33D12C, 0x33D149),
    "match_the_fixed_width_in_the_inline_list": (0x346BA5, 0x346BEB),
    "pass_the_selected_plan_to_lowering": (0x346C57, 0x346C9F),
    "emit_the_plan_blocks": (0x33DF90, 0x33DFAC),
    "dispatch_each_recipe_in_order": (0x27917D, 0x2791B0),
    "resolve_the_first_input_of_opcode_70": (0x83F2B0, 0x83F2D0),
}


class EmissionTrace:
    def __init__(self, probe, arms):
        self.probe, self.arms = probe, arms
        self.active = False
        for site in (ADD_WIDTH, WIDTH_ADDED, TRIAL_RETURN, PLAN_STORED, SELECTED, EMIT, DISPATCH, RECIPE_RETURN):
            probe.machine.hook_add(UC_HOOK_CODE, self.observe, begin=site, end=site)

    def imported_recipes(self):
        p, result = self.probe, {}
        for index, block in self.arms.plan_blocks.items():
            head = block + 0x80
            link, = p.get(head + 8, "Q")
            ordered = []
            while link != head:
                recipe = link - 0x48
                assert recipe in p.allocations and p.get(recipe + 0x60, "Q") == (block,)
                ordered.append(recipe)
                link, = p.get(link + 8, "Q")
                assert link == head or link - 0x48 not in ordered
            result[index] = tuple(ordered)
        return result

    def observe(self, machine, pc, size, data):
        if not self.active:
            return
        p, reg = self.probe, machine.reg_read
        stack = reg(x86.UC_X86_REG_RSP)
        if pc == DISPATCH:
            self.begin_recipe(reg)
        elif pc == RECIPE_RETURN:
            self.finish_recipe(reg)
        else:
            self.stages.append(pc)
            if pc == ADD_WIDTH:
                assert reg(x86.UC_X86_REG_RCX) == self.plan + 0x10
                assert element_count(p.get(reg(x86.UC_X86_REG_RDX), "Q")[0]) == self.width
                assert p.pointer_vector(self.plan + 0x28) == ()
            elif pc == WIDTH_ADDED:
                assert [element_count(v) for v in p.pointer_vector(self.plan + 0x28)] == [self.width]
            elif pc == TRIAL_RETURN:
                assert p.get(stack + 0x30, "Q") == (self.plan,)
            elif pc == PLAN_STORED:
                assert p.get(stack + 0x30, "Q") == (0,)
                assert p.pointer_vector(reg(x86.UC_X86_REG_R15) + 0x248) == (self.plan,)
            elif pc == SELECTED:
                assert p.get(stack + 0x20, "Q") == (self.plan,)
                assert element_count(reg(x86.UC_X86_REG_R8)) == self.width and reg(x86.UC_X86_REG_R9D) == 1
                assert self.imported_recipes() == self.initial
            elif pc == EMIT:
                assert reg(x86.UC_X86_REG_RCX) == self.plan and self.imported_recipes() == self.initial
                state = reg(x86.UC_X86_REG_RDX)
                assert element_count(p.get(state, "Q")[0]) == self.width and p.get(state + 8, "I") == (1,)

    def begin_recipe(self, reg):
        p = self.probe
        assert self.current is None
        self.current = reg(x86.UC_X86_REG_RCX)
        kind, = p.get(self.current + 8, "B")
        if kind != 36:
            return
        assert p.get(reg(x86.UC_X86_REG_RAX) + 0x10, "Q") == (0x841D70,)
        block, = p.get(reg(x86.UC_X86_REG_RDX) + 0x58, "Q")
        self.blocks.add(block)
        abstract, = p.get(self.current + 0xA8, "Q")
        decoded, = p.get(abstract + 0x38, "Q")
        index, instruction, self.source = self.loads[decoded]
        assert self.current in self.initial[index]
        self.sequence.append([index, instruction])
        self.before = p.read_block_code(block)
        assert self.before[-1].opcode == "INT3"

    def finish_recipe(self, reg):
        p = self.probe
        if self.before is not None:
            block, = p.get(reg(x86.UC_X86_REG_R14) + 0x58, "Q")
            after = p.read_block_code(block)
            assert block in self.blocks and after[:-3] == self.before[:-1] and after[-1] == self.before[-1]
            broadcast, move = after[-3:-1]
            assert (self.source.opcode, broadcast.opcode, move.opcode) == ("VMOVSSrm", "VBROADCASTSSYrm", "VMOVDQUYrr")
            dest, *memory = broadcast.operands
            source_dest, *source_memory = self.source.operands
            assert source_dest == (REGISTER, p.register_ids["XMM0"]) and dest[0] == REGISTER
            assert move.operands == ((REGISTER, p.register_ids["YMM0"]), dest)
            for operands in (memory, source_memory):
                assert len(operands) == 5 and operands[:3] == [(REGISTER, p.register_ids["RIP"]), (IMMEDIATE, 1), (REGISTER, 0)]
                assert operands[3][0] == SYMBOL and operands[4] == (REGISTER, 0)
            # The builder creates another symbol expression. Compare the referenced symbol and modifier.
            symbol = p.get(source_memory[3][1], "B3xIQQ")
            assert symbol[0] == 2 and symbol[-1] and p.get(memory[3][1], "B3xIQQ") == symbol
            self.temporaries.append(dest[1])
            self.before = None
        self.current = None

    def inspect(self, loads, condition, taken_exit):
        p, t = self.probe, self.arms
        t.inspect(loads, condition, taken_exit)
        slot, = p.get(p.machine.reg_read(x86.UC_X86_REG_RBP) - 0x70, "Q")
        self.plan, = p.get(slot, "Q")
        self.initial, self.width = self.imported_recipes(), dict(lanes=8, scalable=False)
        self.loads, self.sequence, self.blocks, self.temporaries = {}, [], set(), []
        for index in (1, 2, 3):
            block = t.source_blocks[index]
            begin, = p.get(block, "Q")
            for j, row in enumerate(p.read_block_code(block)):
                if row.opcode == "VMOVSSrm":
                    self.loads[begin + 32 * j] = index, j, row
        assert len(self.loads) == 16
        self.stages, self.before, self.current = [], None, None
        hook = p.machine.hook_add(UC_HOOK_MEM_WRITE, p.body_write, begin=p.body_slot, end=p.body_slot + 7)
        self.active = True
        try:
            p.machine.ctl_flush_tb()
            p.machine.emu_start(IMPORT_DONE, MASK_INPUT, count=5_000_000)
            reg = p.machine.reg_read
            assert reg(x86.UC_X86_REG_RIP) == MASK_INPUT and self.current == t.other_arm - 0x70
            assert reg(x86.UC_X86_REG_RDX) == t.comparison
            assert (reg(x86.UC_X86_REG_R8D), reg(x86.UC_X86_REG_R9D)) == (0, 0)
        finally:
            self.active = False
            p.machine.hook_del(hook)
        assert self.stages == [ADD_WIDTH, WIDTH_ADDED, TRIAL_RETURN, PLAN_STORED, SELECTED, EMIT]
        widths, _, _ = p.shapes[f"head_{loads}"]
        expected = [[index, j] for index in (1, 2) for j in range(widths[index - 1])]
        assert self.sequence == expected and len(self.blocks) == 1
        assert len(set(self.temporaries)) == len(expected)
        clone_blocks = p.pointer_vector(p.clone + 0x3E0)
        body, = self.blocks
        assert body not in t.source_blocks and body in clone_blocks
        assert p.source_graph(p.function) == p.source_caller and p.source_graph(p.helper) == p.source_helper
        assert p.get(p.body_slot, "Q") == (p.output_before,) and not p.publications and not p.fixture_relinks
        rows = p.read_block_code(body)
        assert [r.opcode for r in rows] == ["VBROADCASTSSYrm", "VMOVDQUYrr"] * len(expected) + ["INT3"]
        return dict(header_loads=loads, helper_condition=condition, caller_taken_exit=taken_exit,
                    selected_lanes=8, interleave_count=1, imported_loads=16, emitted_source_locations=self.sequence,
                    broadcast_temporaries=self.temporaries, working_block_index=clone_blocks.index(body),
                    machine_rows_before_mask=len(rows) - 1, mask_recipe_opcode=70, mask_input="original CMP64rr",
                    output_writes=len(p.publications))


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, mnemonic, operands in ((ADD_WIDTH, "call", "0x339fd0"), (0x33D139, "mov", "qword ptr [rdx], rax"),
                                     (SELECTED, "call", "0x33dc90"), (EMIT, "call", "0x8456d0"),
                                     (DISPATCH, "call", "qword ptr [rax + 0x10]"), (MASK_INPUT, "call", "0x2764b0")):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operands)
    probe = HelperPlanProbe(image)
    initialize_terminal_trap(probe, image)
    trace = EmissionTrace(probe, ArmTrace(probe))
    cases = [trace.inspect(n, c, e) for n, c, e in product((1, 6, 10), (4, 5), (False, True))]
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, selected_plans=len(cases),
                source_loads_emitted=sum(len(c["emitted_source_locations"]) for c in cases),
                broadcast_move_rows=sum(c["machine_rows_before_mask"] for c in cases), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
