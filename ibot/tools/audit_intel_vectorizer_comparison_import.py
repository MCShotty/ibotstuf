"""Trace preexisting and planner-inserted integer comparisons into Intel's vector plans."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.vector_masks import integer_compare_immediate, prescan_marks_branch_or_compare
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_initial_plan import COUNT_ACCEPTED, IMPORT_DONE
from .audit_intel_vectorizer_integer_predicates import FORMS, INT_CMP, IntegerPlans, branch_bytes, run_branches
from .audit_intel_vectorizer_plan_arms import JOIN, UNARY, UNARY_RETURN
from .audit_intel_vectorizer_terminal_consumers import pointer_set
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import BUILDER, DESCRIPTORS, OPCODE_COUNT, VTABLE


IS_BRANCH, BRANCH_RESULT, COMPARE_RESULT, MARK = 0x39B9C0, 0x33D732, 0x33D74A, 0x33D7E8
VISIT, REGISTER_RECIPE, LOOKUP, CHOSEN = 0x33C171, 0x33C830, 0x3484B3, 0x348510
RANGES = {
    "classify_earlier_machine_instructions": (0x33D718, 0x33D759),
    "exclude_the_lifted_instruction_by_identity": (0x33D7D4, 0x33D807),
    "prepare_the_branch_before_walking_its_block": (0x33C09A, 0x33C0B1),
    "skip_marked_instructions": (VISIT, 0x33C1B8),
    "register_the_imported_instruction_recipe": (0x33C81A, 0x33C838),
    "lookup_a_recipe_or_use_an_external_input": (0x34848B, 0x3484CF),
    "choose_the_mask_for_this_successor": (0x348502, 0x34851B),
    "x86_branch_excludes_marked_tail_calls": (IS_BRANCH, 0x39BA07),
}
ARITHMETIC = tuple(form for form in FORMS if form.startswith(("ADD", "AND", "SUB")))


class ComparisonImport(IntegerPlans):
    def prepare_source(self, shape, flags, condition, taken_exit):
        super().prepare_source(shape, flags, condition, taken_exit)
        if self.explicit_compare:
            header = self.pointer_vector(self.helper + 0x3E0)[0]
            rows = self.read_block_code(header)
            compare = integer_compare_immediate(FORMS[self.form], self.register_ids["RCX"], 0)
            self.write_block_code(header, (*rows[:-1], Row(compare.opcode, 0, compare.operands), rows[-1]), 0)
            self.source_helper = self.source_graph(self.helper)

    def marked_by_opcode(self, opcode, operands):
        flags, = self.get(DESCRIPTORS - opcode * 32 + 0x10, "I")
        return prescan_marks_branch_or_compare(opcode, flags, operands)

    def inspect_import(self, encoder, form, cc, explicit=False):
        self.form, self.explicit_compare = form, explicit
        result = self.run("head_6", "branch_and_returns", cc, False)
        assert result["outcome"] == "count_accepted" and not self.supply_type and not self.fixture_relinks
        blocks = self.pointer_vector(self.clone + 0x3E0)
        header = blocks[1]
        lifted = self.read_tree(self.get(self.module, "Q")[0])[self.clone]
        block = self.read_tree(self.get(lifted, "Q")[0])[header]
        rows = self.read_block_code(header)
        nodes = self.read_vector(block + 0x10)
        branch = nodes[-1]
        flags = self.operand_slots(branch)[-1]
        original = nodes[-3:] if explicit else nodes[-2:]
        scalar = rows[-len(original):]
        expected_marks = {node for node, row in zip(original, scalar)
                          if self.marked_by_opcode(self.opcodes[row.opcode], row.operands)}
        marks, considered, skip, recipes = set(), set(), {}, {}
        lookups, chosen, complements, join_inputs = [], [], [], []
        complement_input = []

        def watch(machine, pc, size, data):
            reg = machine.reg_read
            flag_node, = self.get(flags, "Q")
            relevant = (*original, flag_node)
            if pc in (BRANCH_RESULT, COMPARE_RESULT, MARK):
                source = reg(x86.UC_X86_REG_R13)
                if source not in original:
                    return
                if pc == BRANCH_RESULT:
                    considered.add(source)
                    assert bool(reg(x86.UC_X86_REG_AL)) == (source == branch)
                elif pc == COMPARE_RESULT:
                    assert source != branch
                    assert bool(reg(x86.UC_X86_REG_AL)) == (source in expected_marks)
                else:
                    marks.add(source)
            elif pc == VISIT:
                source, = self.get(reg(x86.UC_X86_REG_RBX), "Q")
                if source in relevant:
                    assert source not in skip
                    skip[source] = source in pointer_set(self, reg(x86.UC_X86_REG_R8) + 0x298)
            elif pc == REGISTER_RECIPE:
                source, recipe = reg(x86.UC_X86_REG_R15), reg(x86.UC_X86_REG_R14)
                if source in relevant:
                    assert source not in recipes and self.get(recipe + 8, "B") == (36,)
                    assert self.get(recipe + 0xA8, "Q") == (source,)
                    recipes[source] = recipe
            elif pc == LOOKUP and reg(x86.UC_X86_REG_RBX) == flag_node:
                entry = reg(x86.UC_X86_REG_RAX)
                if entry:
                    assert self.get(entry + 0x10, "Q") == (recipes[flag_node] + 0x70,)
                lookups.append(bool(entry))
            elif pc == CHOSEN and reg(x86.UC_X86_REG_R13) == header:
                value = reg(x86.UC_X86_REG_RBX)
                recipe = recipes.get(flag_node)
                assert self.get(value + 0x28, "2Q") == ((0, recipe) if recipe else (flag_node, 0))
                if recipe:
                    assert value == recipe + 0x70
                chosen.append((blocks.index(reg(x86.UC_X86_REG_R12)), value))
            elif pc == UNARY:
                start, count = self.get(reg(x86.UC_X86_REG_R8), "2Q")
                assert count == 1 and reg(x86.UC_X86_REG_EDX) == 70
                complement_input.extend(self.get(start, "Q"))
            elif pc == UNARY_RETURN:
                complements.append(reg(x86.UC_X86_REG_RAX) + 0x70)
            elif pc == JOIN:
                join_inputs.append((reg(x86.UC_X86_REG_RDX), reg(x86.UC_X86_REG_R8)))

        sites = (BRANCH_RESULT, COMPARE_RESULT, MARK, VISIT, REGISTER_RECIPE, LOOKUP, CHOSEN, UNARY, UNARY_RETURN, JOIN)
        hooks = [self.machine.hook_add(UC_HOOK_CODE, watch, begin=s, end=s) for s in sites]
        self.continuing = True
        try:
            self.machine.ctl_flush_tb()
            self.machine.emu_start(COUNT_ACCEPTED, IMPORT_DONE, count=6_000_000)
            assert self.machine.reg_read(x86.UC_X86_REG_RIP) == IMPORT_DONE
        finally:
            self.continuing = False
            for hook in hooks:
                self.machine.hook_del(hook)
        flag_node, = self.get(flags, "Q")
        inserted = flag_node not in original
        assert inserted == (form in ARITHMETIC and cc == 4 and not explicit)
        relevant = self.read_vector(block + 0x10)[-(len(original) + int(inserted)):]
        prepared = self.read_block_code(header)[-len(relevant):]
        assert considered == set(original) and marks == expected_marks
        assert set(skip) == set(relevant) and {n for n, excluded in skip.items() if excluded} == marks
        assert set(recipes) == set(relevant) - marks and flag_node == relevant[-2]
        assert lookups == [flag_node in recipes] * 2
        assert [i for i, _ in chosen] == [2, 3] and chosen[0][1] == chosen[1][1]
        assert complement_input == [chosen[0][1]] and len(complements) == 1
        assert join_inputs == [(chosen[0][1], complements[0])]
        assert self.source_graph(self.helper) == self.source_helper and self.source_graph(self.function) == self.source_caller
        assert not self.publications and self.get(self.body_slot, "Q") == (self.output_before,)
        status = [dict(opcode=row.opcode, present_at_prescan=n in considered, marked=n in marks,
                       skipped_at_import=skip[n], instruction_recipe=n in recipes) for n, row in zip(relevant, prepared)]
        return dict(producer=form, condition=cc, bits=FORMS[form], explicit_compare=explicit,
                    source=branch_bytes(self, encoder, scalar), prepared=branch_bytes(self, encoder, prepared),
                    flag_producer=prepared[-2].opcode, plan_source="recipe" if flag_node in recipes else "external",
                    lookup_hits=lookups, arm_sources=["selected_value", "complement_70"],
                    join_sources=["selected_value", "complement_70"], instructions=status)


def classify(probe):
    raw, data = probe.stack_pointer - 0x600, probe.stack_pointer - 0x400

    def check(opcode, operands):
        probe.put_instruction(raw, data, opcode, 0, 0, operands)
        args = ((x86.UC_X86_REG_RCX, BUILDER), (x86.UC_X86_REG_RDX, raw))
        branch = bool(probe.call(IS_BRANCH, args) & 255)
        marked = branch or bool(probe.call(INT_CMP, args) & 255)
        assert probe.marked_by_opcode(opcode, operands) == marked
        return marked

    marked = [probe.opcode_name(op) for op in range(OPCODE_COUNT) if check(op, ())]
    head = ((REGISTER, probe.register_ids["RCX"]),)
    marker = (6, 0)
    variants = [(), (marker,), ((IMMEDIATE, 4 << 56),), (marker, (IMMEDIATE, 5 << 56), *head)]
    variants += [(marker, (IMMEDIATE, a << 56), (IMMEDIATE, b << 56)) for a, b in product((3, 4, 5, 6), repeat=2)]
    controls = []
    for name, extra in product(("JCC_1", "JMP_4", "CMP32ri", "ADD32ri8", "VUCOMISSrr"), variants):
        operands = head + extra
        controls.append(dict(opcode=name, operands=operands, marked=check(probe.opcodes[name], operands)))
    return marked, controls


def audit(dll):
    raw = dll.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=raw, fast_load=True)
    ins, spans = observe_instruction_ranges(dll, image, RANGES)
    for site, operands in ((0x33D72F, "qword ptr [rax + 0x18]"), (0x33D744, "qword ptr [rax + 0x770]"),
                           (MARK, "qword ptr [rax + 0x20], r13"), (0x33C09A, "0x3485e0"),
                           (0x33C1B2, "0x33c8c3"), (REGISTER_RECIPE, "qword ptr [rax], r14"),
                           (0x348508, "0x27b9b0"), (0x348516, "qword ptr [rax], r12")):
        assert ins[site].op_str == operands
    for slot, method in ((0x18, IS_BRANCH), (0x770, INT_CMP)):
        assert image.get_qword_at_rva(VTABLE + slot) == image.OPTIONAL_HEADER.ImageBase + method
    probe, encoder = ComparisonImport(image), EmissionProbe(image)
    marked, controls = classify(probe)
    cases = [probe.inspect_import(encoder, form, cc) for form, cc in product(FORMS, (2, 4, 5, 10))]
    pairs = []
    for form in ARITHMETIC:
        supplied = probe.inspect_import(encoder, form, 4, explicit=True)
        inserted = next(c for c in cases if c["producer"] == form and c["condition"] == 4)
        assert inserted["prepared"] == supplied["prepared"] == supplied["source"] != inserted["source"]
        assert (inserted["plan_source"], supplied["plan_source"]) == ("recipe", "external")
        pairs.append(dict(producer=form, identical_prepared=supplied["prepared"], flag_producer=supplied["flag_producer"]))
        cases.append(supplied)
    run_branches(cases)
    return dict(sha256=REFERENCE_SHA256, ranges=spans, opcode_count=OPCODE_COUNT, marked_unannotated=marked,
                annotation_controls=controls, matched_pairs=pairs, plan_sources=Counter(c["plan_source"] for c in cases),
                scalar_host_pairs=sum(c["host_pairs"] for c in cases),
                stages=["pre-scan of the original scalar instructions", "branch preparation in the working clone",
                        "complete plan import including both successor masks and their join"], cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
