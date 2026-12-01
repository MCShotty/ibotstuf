"""Trace the generated helper's recurrence, count types, and loop scaffold."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_callee_clone import NESTED_LOWER, VectorizerCalleeCloneProbe
from .audit_intel_vectorizer_deferred_joins import VectorizerDeferredJoinProbe
from .audit_intel_vectorizer_driver_lowering import CONTEXT_STACK
from .audit_intel_vectorizer_latch_count_types import TYPE_RESOLVED
from .audit_intel_vectorizer_lowering_body import SCAFFOLD_RETURN
from .audit_intel_vectorizer_symbolic_counts import ADDOPS_INLINE_THRESHOLD
from .audit_intel_x86_shortening import MASK64, map_ranges


RELINK, MATCH_LATCH, NESTED_RETURN = 0x827830, 0x8338E3, NESTED_LOWER + 5
RANGES = {
    "relink_a_use_of_the_previous_definition": (0x827A15, 0x827A8E),
    "recognize_the_returning_definition_as_a_recurrence": (0x833856, 0x8338F3),
    "interpret_the_expression_as_a_recurrence": (0x115E520, 0x115E55D),
    "apply_the_count_and_prepare_the_scaffold": (0x346C57, SCAFFOLD_RETURN),
}
CODE = (0x278000, 0x27B000, 0x27F000, 0x28E000, 0x2C3000, 0x33A000, 0x33D000, 0x3A5000, 0xACB000)
REBASED_SLOTS = {0x1753540: 0x5421E0, 0x1753548: 0x542260, 0x17535A8: 0x2787E0}
MODES = ("original", "relinked", "typed", "relinked_default")


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x827A15, "cmp", "qword ptr [r9 + rcx], rsi"), (0x827A66, "mov", "qword ptr [rdx], r13"),
        (MATCH_LATCH, "cmp", "qword ptr [rax + rcx], r14"), (0x8338F1, "xor", "eax, eax"),
        (0x115E52E, "cmp", "word ptr [rax + 0x18], 8"), (0x346C9A, "call", "0x33dc90"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    image.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    relocations = {entry.rva for block in image.DIRECTORY_ENTRY_BASERELOC for entry in block.entries if entry.type == 10}
    for slot, target in REBASED_SLOTS.items():
        assert slot in relocations and unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    return dict(ranges=ranges, relocated_slots=REBASED_SLOTS,
                support={hex(page): hashlib.sha256(read_rva(image, page, 0x1000)).hexdigest() for page in CODE},
                fixtures=["original generated helper from the callee clone replay",
                          "original latch operand, or a control calling Intel's relinker on the latch",
                          "the two component controls disable addition flattening to expose the count builders",
                          "second control supplying native i64 at both count builder calls",
                          "relinked_default corrects only the latch operand and uses Intel's arithmetic defaults",
                          "stop at nested return, unresolved type lookup, or completed scaffold"])


class VectorizerCalleeRecurrenceProbe(VectorizerCalleeCloneProbe):
    operand_slots = VectorizerDeferredJoinProbe.operand_slots
    uses = VectorizerDeferredJoinProbe.uses

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple((page, page + 0x1000) for page in CODE),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for site in self.service_hooks:
            if site & -0x1000 in CODE:
                self.machine.mem_write(site, b"\xc3")
        for slot, target in REBASED_SLOTS.items():
            self.put(slot, "Q", target)
        self.machine.hook_add(UC_HOOK_CODE, self.record_latch_match, begin=MATCH_LATCH, end=MATCH_LATCH)

    def record_nested_call(self, uc, address, size, data):
        if not self.nested:
            super().record_nested_call(uc, address, size, data)

    def read_count(self, expression, depth=0):
        if not self.nested:
            return super().read_count(expression, depth)
        assert depth < 9
        kind, = self.get(expression + 0x18, "H")
        if kind == 16:
            return None
        if kind == 0:
            constant, = self.get(expression + 0x20, "Q")
            assert self.get(constant, "B") == (0x11,)
            value, width = self.get(constant + 0x18, "QI")
            return "integer", width, value
        if kind == 15:
            value, = self.get(expression - 8, "Q")
            assert self.get(value, "B") == (0x1D,)
            return "register", self.get(value + 0x114, "I")[0]
        if kind == 3:
            operand, target = self.get(expression + 0x20, "2Q")
            tag, = self.get(target + 8, "I")
            assert tag & 255 == 0xD
            return "extend", tag >> 8, self.read_count(operand, depth + 1)
        names = {5: "add", 6: "multiply", 8: "recurrence"}
        assert kind in names
        operands, count = self.get(expression + 0x20, "2Q")
        assert 1 <= count <= 8
        return names[kind], tuple(self.read_count(operand, depth + 1) for operand in self.get(operands, f"{count}Q"))

    def record_unrecognized(self, uc, address, size, data):
        if not self.nested:
            return super().record_unrecognized(uc, address, size, data)
        register, = self.get(uc.reg_read(x86.UC_X86_REG_R12) + 0x110, "I")
        self.unknown_recurrences.append(register)

    def record_latch_match(self, uc, address, size, data):
        if self.nested and uc.reg_read(x86.UC_X86_REG_R14) == self.counter_phi:
            slot = uc.reg_read(x86.UC_X86_REG_RAX) + uc.reg_read(x86.UC_X86_REG_RCX)
            self.matches.append(self.get(slot, "Q") == (self.counter_phi,))

    def relink_latch(self, latch, entry, slot):
        assert slot in self.uses(entry) and slot not in self.uses(self.counter_phi)
        registers = self.machine.context_save()
        stack = self.stack_pointer
        self.stack_pointer = CONTEXT_STACK + 0xE008
        try:
            self.call(RELINK, ((x86.UC_X86_REG_RCX, latch), (x86.UC_X86_REG_RDX, entry),
                               (x86.UC_X86_REG_R8, self.counter_phi), (x86.UC_X86_REG_R9, 400)), count=70_000)
        finally:
            self.stack_pointer = stack
            self.machine.context_restore(registers)
        assert self.get(slot, "Q") == (self.counter_phi,)
        assert slot not in self.uses(entry) and slot in self.uses(self.counter_phi)

    def check_nested(self, taken_exit, mode):
        self.nested, self.supply_type = False, False
        self.builder_calls.clear()
        self.recurrences.clear()
        self.predicates.clear()
        self.derived.clear()
        self.unknown_recurrences, self.materializations, self.matches = [], [], []
        old_threshold = mode in ("relinked", "typed")
        self.check_clone(taken_exit, 0x600, 9600, zero_option=ADDOPS_INLINE_THRESHOLD if old_threshold else None)
        self.nested = True
        blocks = self.pointer_vector(self.clone + 0x3E0)
        lifted = self.read_tree(self.get(self.module, "Q")[0])[self.clone]
        mapping = self.read_tree(self.get(lifted, "Q")[0])
        self.counter_phi, = (node for node in self.read_vector(lifted + 0xD0) if self.get(node + 0x110, "I") == (400,))
        entry, step = (self.get(operand, "Q")[0] for operand in self.operand_slots(self.counter_phi))
        for value, opcode in ((entry, "XOR32rr"), (step, "ADD32ri")):
            decoded, = self.get(value + 0x38, "Q")
            assert self.opcode_name(self.get(decoded, "I")[0]) == opcode
        latch = mapping[blocks[2]]
        assert step in self.read_vector(latch + 0x10)
        slot = self.operand_slots(step)[0]
        assert self.get(slot, "Q") == (entry,)
        if mode != "original":
            self.relink_latch(latch, entry, slot)
        self.supply_type = mode == "typed"
        compiler, = self.get(self.module + 0x1D0, "Q")
        self.integer_type = self.get(compiler, "Q")[0] + 0x860
        assert self.get(self.integer_type, "QI") == (compiler, 0x400D)
        self.recurrences.clear()
        self.machine.ctl_flush_tb()
        builds_scaffold = mode in ("typed", "relinked_default")
        self.machine.emu_start(NESTED_LOWER, SCAFFOLD_RETURN if builds_scaffold else NESTED_RETURN, count=3_000_000)
        stop = self.machine.reg_read(x86.UC_X86_REG_RIP)
        backedges = None if mode == "original" else ("add", (("integer", 64, MASK64), ("extend", 64, ("register", 404))))
        assert self.predicates == [33, 33] and self.counts[1:] == [backedges]
        assert self.derived[1:] == ([] if backedges is None else [backedges])
        assert self.matches == ([False, False] if mode == "original" else [True])
        found = [self.get(node + 0x110, "I")[0] for node, _ in self.recurrences]
        assert found == ([] if mode == "original" else [400])
        assert self.unknown_recurrences == ([400, 28] if mode == "original" else [28])
        after = self.pointer_vector(self.clone + 0x3E0)
        guard = None
        if mode == "original":
            assert stop == NESTED_RETURN and self.machine.reg_read(x86.UC_X86_REG_RAX) & 255 == 0
            assert after == blocks and not self.builder_calls and not self.materializations
        elif mode == "relinked":
            assert stop == TYPE_RESOLVED and after == blocks and not self.materializations
            assert self.builder_calls == [dict(source=404, destination=408, immediate=-1,
                                               fixture_type_bits=None, inferred_type_bits=None)]
        else:
            assert stop == SCAFFOLD_RETURN and after[:len(blocks)] == blocks and len(after) == 8
            trip = 404
            if self.supply_type:
                trip = 412
                assert self.builder_calls == [dict(source=source, destination=dest, immediate=step, fixture_type_bits=64)
                                              for source, dest, step in ((404, 408, -1), (408, 412, 1))]
            else:
                assert not self.builder_calls
            assert self.materializations == [(trip, False), (trip, True)]
            compare, branch = self.read_block_code(after[0])[-2:]
            opcode = "CMP64ri32" if self.supply_type else "CMP32ri"
            assert compare == Row(opcode, 0, ((REGISTER, trip), (IMMEDIATE, 8)))
            assert branch.opcode == "JCC_1" and branch.operands[0][0] == SYMBOL and branch.operands[1] == (IMMEDIATE, 6)
            guard = dict(register=trip, width=8, compare_opcode=opcode, branch_condition=6)
        assert not self.locked
        return dict(taken_exit=taken_exit, mode=mode, stop_rva=stop, backedge_count=backedges,
                    recurrence_registers=found, unrecognized_registers=self.unknown_recurrences,
                    latch_matches=self.matches, count_builders=self.builder_calls.copy(), guard=guard, blocks=len(after))


def compare(probe):
    witnesses = [probe.check_nested(*args) for args in product((False, True), MODES)]
    return dict(cases=len(witnesses), original_returns=sum(row["stop_rva"] == NESTED_RETURN for row in witnesses),
                identified_recurrences=sum(len(row["recurrence_registers"]) for row in witnesses),
                scaffolds=sum(row["guard"] is not None for row in witnesses), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerCalleeRecurrenceProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
