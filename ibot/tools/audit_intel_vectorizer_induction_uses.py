"""Replay the original induction-use and exit-compare checks."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_false_dep_recovery_scan import FUSION_TABLE, RANGES as COMPARE_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone_worker import Row
from .audit_intel_mispredict_admission import RANGES as ITERATOR_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_callee_outputs import RANGES as USE_RANGES
from .audit_intel_vectorizer_induction import VectorizerInductionProbe
from .audit_intel_vectorizer_lift_branches import CANONICALIZE, SUPPORTED as BRANCH_CODE
from .audit_intel_vectorizer_lift_memory import Address
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, RETURN, VTABLE, map_ranges


CHECK, CHECK_COMPARE_OPERAND = 0x341740, 0x825DB0
RANGES = {
    "check_induction_value_consumers_and_loop_exit_compares": (CHECK, 0x3423DB),
    "compare_mentions_selected_update": (CHECK_COMPARE_OPERAND, 0x825E16),
    "classify_loop_exit_compare_opcode": COMPARE_RANGES["fusion_opcodes"],
}
SUPPORT = (
    *BRANCH_CODE, FUSION_TABLE, COMPARE_RANGES["may_fuse_with_branch"], ITERATOR_RANGES["last_non_pseudo_instruction"],
    USE_RANGES["collect_attached_uses"], USE_RANGES["follow_forwarding_values_to_uses"],
)
BRANCH_METHODS = {
    0x20: 0x39A080, 0x68: 0x39A110, 0x770: 0x3A3120, 0x940: 0x39DE20,
    0x948: CANONICALIZE, 0x5D8: 0x3A2B20,
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x3419A2, "call", "0x3413e0"), (0x341B18, "call", "0x82ff60"), (0x341B81, "cmp", "byte ptr [r10 + 0x84], 0"),
        (0x341B8F, "cmp", "qword ptr [r10 + 0xe0], r14"), (0x341C03, "cmp", "r11, 1"),
        (0x341D37, "call", "0x291ab0"), (0x341EEB, "call", "0x2c4550"),
        (0x341F0E, "call", "qword ptr [rax + 0x18]"), (0x341F30, "call", "qword ptr [rax + 0x770]"),
        (0x342167, "call", "0x825db0"), (0x825DF8, "cmp", "qword ptr [rax + rcx], rdx"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(address)
    return dict(ranges=ranges, fixtures=["decoded loop with optional memory and exit branch",
                                         "native lift, induction recognition, loop metadata, and use tracking",
                                         "compiler constants and function registry",
                                         "native validation and publication of accepted recurrence sets"])


class VectorizerInductionUseProbe(VectorizerInductionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x3AE380, 0x3AE3C0),), UC_PROT_READ, reuse_pages=True)
        self.put(ANALYSIS_VTABLE + 0x20, "Q", 0x2DB630)
        for slot, target in BRANCH_METHODS.items():
            self.put(VTABLE + slot, "Q", target)
        self.compares = []
        self.machine.hook_add(UC_HOOK_CODE, self.record_compare, begin=CHECK_COMPARE_OPERAND, end=CHECK_COMPARE_OPERAND)

    def record_compare(self, uc, address, size, data):
        self.compares.append((uc.reg_read(UC_X86_REG_RCX), uc.reg_read(UC_X86_REG_RDX)))

    def uses_of_counter(self, use):
        if use == "none":
            return ()
        if use == "copy":
            return (self.row("MOV64rr", 0x102, "R12", "RAX"),)
        store = use in ("store_index", "stored_value", "index_and_value")
        base = "RAX" if use in ("base", "base_and_index") else "RBX"
        index = "RAX" if use in ("load_index", "store_index", "base_and_index", "index_and_value", "two_index_reads") else "RCX"
        row = self.encode(Address(base, index, 4), store, 64, 0x102, {})
        operand = (REGISTER, self.register_ids["RDX"])
        if use not in ("stored_value", "index_and_value"):
            args = (*row.operands[:-1], operand) if store else (operand, *row.operands[1:])
            row = row._replace(operands=args)
        return (row, row._replace(location=0x103)) if use == "two_index_reads" else (row,)

    def check_uses(self, use, branch, size, increment):
        edges = ((1,), *((i + 1,) for i in range(1, size)), (1, size + 1), ())
        incoming = tuple(tuple(i for i, targets in enumerate(edges) for dst in targets if dst == k)
                         for k in range(len(edges)))
        function, blocks, module, context, compiler_state = self.prepare_decoded_blocks(
            edges, incoming, ((),) * len(edges)
        )
        self.seed_constants(module, context, compiler_state, (4, 5, 16))
        counter, other = ((REGISTER, self.register_ids[name]) for name in ("RAX", "RCX"))
        start = self.row("XOR64rr", 0x100, "RAX", "RAX", "RAX")
        update = (self.row("INC64r", 0x104, "RAX", "RAX") if increment
                  else Row("ADD64ri8", 0x104, (counter, counter, (IMMEDIATE, 1))))
        suffix = ()
        if branch in ("compare_only", "compare_update", "compare_other"):
            operand = other if branch == "compare_other" else counter
            suffix += (Row("CMP64ri8", 0x106, (operand, (IMMEDIATE, 16))),)
        if branch in ("branch_only", "compare_update", "compare_other"):
            label, = self.get(blocks[1] + 0x70, "Q")
            expression = self.symbolic_reference(label, 0)
            suffix += (Row("JCC_1", 0x108, ((SYMBOL, expression), (IMMEDIATE, 5))),)
        self.write_block_code(blocks[0], (start,), 0)
        uses = self.uses_of_counter(use)
        if size == 1:
            self.write_block_code(blocks[1], (*uses, update, *suffix), 0)
        else:
            self.write_block_code(blocks[1], uses, 0)
            self.write_block_code(blocks[size], (update, *suffix), 0)
        abstract = self.run_native_lift(function, module, context, end=RETURN)
        loop = self.discover_loop(function, blocks, edges, 1, size)
        module_tree = self.reserve(0x60)
        put_address_tree(self, module_tree, ((function, abstract),), stride=0x30)
        self.put(module, "2Q", module_tree, 1)
        lifted = self.read_tree(self.get(abstract, "Q")[0])
        latch_nodes = self.read_vector(lifted[blocks[size]] + 0x10)
        update_node = latch_nodes[-1 - len(suffix)]
        counter_reg = self.register_ids["RAX"]
        assert self.get(update_node + 0x110, "I") == (counter_reg,)
        phi, = (node for node in self.read_vector(abstract + 0xD0) if self.get(node + 0x110, "I") == (counter_reg,))
        phi_set, phi_head, update_set, update_head = (self.reserve(n) for n in (16, 0x28, 16, 0x28))
        for handle, head in ((phi_set, phi_head), (update_set, update_head)):
            self.put(handle, "2Q", head, 0)
            self.put(head, "3QH", head, head, head, 0x101)
        self.put(self.stack_pointer + 0x28, "Q", update_set)
        self.compares.clear()
        admitted = self.call(CHECK, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, loop),
                                     (UC_X86_REG_R8, module), (UC_X86_REG_R9, phi_set)), count=500_000) & 255
        allowed_use = use in ("none", "load_index", "store_index", "two_index_reads")
        expected = allowed_use and branch != "compare_other"
        assert admitted == expected, (use, branch, size, increment, admitted)
        checks_compare = allowed_use and branch in ("compare_update", "compare_other")
        assert self.compares == ([(latch_nodes[-2], update_node)] if checks_compare else [])
        for handle, head, value in ((phi_set, phi_head, phi), (update_set, update_head, update_node)):
            assert self.get(handle + 8, "Q") == (expected,)
            root, = self.get(head + 8, "Q")
            assert self.get(root + 0x20, "Q") == (value,) if expected else root == head
        return dict(cases=1, admitted=admitted, compare_checks=len(self.compares), published_values=2 * admitted)


def compare(probe):
    totals, witnesses = Counter(), {}
    uses = ("none", "load_index", "store_index", "two_index_reads", "base", "base_and_index",
            "stored_value", "index_and_value", "copy")
    branches = ("none", "compare_only", "branch_only", "compare_update", "compare_other")
    for use, branch, size, increment in product(uses, branches, (1, 2), (False, True)):
        result = probe.check_uses(use, branch, size, increment)
        totals.update(result)
        if size == 1 and not increment and (use == "load_index" or branch == "none"):
            witnesses[f"{use}_{branch}"] = dict(admitted=bool(result["admitted"]), compare_checks=result["compare_checks"])
    return dict(totals=dict(totals), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerInductionUseProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
