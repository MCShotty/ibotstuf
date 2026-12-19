"""Replay callee address summaries and the caller-relative loop check."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_method_fetch import RANGES as VECTOR_RANGES
from .audit_intel_icp_method_pairing import RANGES as MAP_RANGES, put_address_tree
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_exception_refresh import RANGES as TREE_RANGES
from .audit_intel_split_profile_call_graph import METHODS as CALL_METHODS, RANGES as CALL_RANGES, write_profile_call_symbols
from .audit_intel_vectorizer_callee_cache import BUILD_CACHE, RANGES as CACHE_RANGES
from .audit_intel_vectorizer_callee_outputs import RANGES as OUTPUT_RANGES, WRITES
from .audit_intel_vectorizer_callee_registers import METHODS as REGISTER_METHODS, RANGES as REGISTER_RANGES
from .audit_intel_vectorizer_lift_calls import VectorizerLiftCallProbe
from .audit_intel_vectorizer_lift_memory import Address
from .audit_intel_vectorizer_loop_addresses import ADMIT, RANGES as ADMISSION_RANGES, SUPPORT as ADMISSION_SUPPORT
from .audit_intel_vectorizer_loop_addresses import VectorizerLoopAddressProbe
from .audit_intel_x86_shortening import RETURN, VTABLE, map_ranges


CHECK_OWNER = 0x340110
RANGES = {
    "cache_summaries_for_selected_loop_calls": CACHE_RANGES["build_and_reuse_vectorizer_callee_cache"],
    "check_lifted_loop_instructions": ADMISSION_RANGES["admit_loop_with_invariant_memory_base"],
    "test_caller_definition_block_membership": (CHECK_OWNER, ADMIT),
    "collect_callee_memory_address_nodes": OUTPUT_RANGES["collect_write_values_in_order"],
    "check_callee_stack_or_frame_base": REGISTER_RANGES["check_stack_and_frame_register_definitions"],
}
SUPPORT = (
    *ADMISSION_RANGES.values(), *ADMISSION_SUPPORT, *CACHE_RANGES.values(), *OUTPUT_RANGES.values(),
    *REGISTER_RANGES.values(), TREE_RANGES["insert_visited_block"], MAP_RANGES["insert_mapping_node"],
    (0x4AFDE0, 0x4AFEE4), VECTOR_RANGES["insert_fetch_pointer"], CALL_RANGES["is_native_call"], (0x2DB6B0, 0x2DB6CB),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x3404E9, "call", "0x825eb0"), (0x3405A9, "mov", "r13, qword ptr [rax + 0x48]"),
        (0x34062C, "mov", "rax, qword ptr [rbp + 0x7f]"), (0x34072A, "mov", "r8, qword ptr [rax + rcx]"),
        (0x34074C, "call", "0x340110"), (0x3408C1, "mov", "r8, qword ptr [rax + rcx]"),
        (0x3408DA, "call", "0x340110"), (0x34015B, "sete", "al"),
        (0x832004, "cmp", "byte ptr [rax + 0x84], 0"), (0x83200D, "mov", "rcx, qword ptr [rax + 0xd8]"),
        (0x832124, "cmp", "byte ptr [rax + 0x84], 0"), (0x832131, "mov", "rcx, qword ptr [rax + 0x180]"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(address)
    return dict(ranges=ranges, fixtures=["decoded caller loop and callee bodies",
                                         "native lifts, loop analysis, and summary construction",
                                         "symbol and function indexes, compiler constant and type caches",
                                         "callee-address path of loop admission"])


class VectorizerCalleeAddressProbe(VectorizerLiftCallProbe):
    discover_loop = VectorizerLoopAddressProbe.discover_loop
    discover_loops = VectorizerLoopAddressProbe.discover_loops

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for slot, target in REGISTER_METHODS:
            self.put(VTABLE + slot, "Q", target)
        for table, slot, target in CALL_METHODS:
            self.put(table + slot, "Q", target)
        self.checked_owners = []
        self.summary_builds = 0
        self.machine.hook_add(UC_HOOK_CODE, self.record_owner, begin=CHECK_OWNER, end=CHECK_OWNER)
        self.machine.hook_add(UC_HOOK_CODE, self.record_summary, begin=WRITES, end=WRITES)

    def record_owner(self, uc, address, size, data):
        self.checked_owners.append(uc.reg_read(UC_X86_REG_R8))

    def record_summary(self, uc, address, size, data):
        self.summary_builds += 1

    def check_callee_addresses(self, mode, size, store, paired, repeated):
        edges = ((1,), *((i + 1,) for i in range(1, size)), (1, size + 1), ())
        incoming = tuple(tuple(i for i, targets in enumerate(edges) for dst in targets if dst == k)
                         for k in range(len(edges)))
        function, blocks, module, self.context, compiler_state = self.prepare_decoded_blocks(edges, incoming, ((),) * len(edges))
        self.states_after_call.clear()
        self.resolved = 0
        self.seed_constants(module, self.context, compiler_state, ())
        callee, helper_blocks = self.prepare_graph(((),), ((),), (0,), ())
        self.put(callee + 0xA0, "Q", self.context)
        base = {"rip": "RIP", "stack_base": "RSP", "frame_base": "RBP"}.get(mode, "RBX")
        index = "" if base == "RIP" else "R8"
        exprs = {"constant": self.symbolic_reference(self.reserve(0x30), 4)} if base == "RIP" else {}
        spec = Address(base, index, expression="constant" if exprs else "")
        local_callee = {"callee_base": base, "callee_index": index, "frame_assignment": "RSP"}.get(mode, "")
        rows = (self.row("MOV64rr", 0x200, local_callee, "R15"),) if local_callee else ()
        rows += (self.encode(spec, store, 64, 0x210, exprs),)
        if paired:
            rows += (self.encode(spec, not store, 64, 0x220, exprs),)
        self.write_block_code(helper_blocks[0], rows, 0)
        lifted_callee = self.run_native_lift(callee, module, self.context, end=RETURN)
        callee_blocks = self.read_tree(self.get(lifted_callee, "Q")[0])
        callee_nodes = self.read_vector(callee_blocks[helper_blocks[0]] + 0x10)
        expected_addresses = tuple(self.get(node + 0x180, "Q")[0] for node in callee_nodes[int(bool(local_callee)):])

        registry = self.reserve(0x90)
        put_address_tree(self, registry, ((callee, lifted_callee),), stride=0x30)
        self.put(module, "2Q", registry, 1)
        symbol, = write_profile_call_symbols(self, self.context, (callee,), (0,))
        expression = self.symbolic_reference(symbol, 0)
        entry = tuple(self.row("MOV64rr", 0x100 + i, reg, "R10")
                      for i, reg in enumerate((base, index)) if reg and reg != "RIP")
        self.write_block_code(blocks[0], entry, 0)
        call = Row("CALL64pcrel32", 0x110, ((SYMBOL, expression),))
        local_caller = {"caller_base": base, "caller_index": index}.get(mode, "")
        body = (self.row("MOV64rr", 0x10F, local_caller, "R12"), call) if local_caller else (call,)
        if repeated:
            body += (call._replace(location=0x120),)
        self.write_block_code(blocks[1], body, 0)
        lifted = self.run_native_lift(function, module, self.context, end=RETURN)
        put_address_tree(self, registry, ((callee, lifted_callee), (function, lifted)), stride=0x30)
        self.put(module, "2Q", registry, 2)
        loop = self.discover_loop(function, blocks, edges, 1, size)

        state, head, selection, selected = (self.reserve(size) for size in (0x40, 0x68, 24, 8))
        self.put(state + 0x10, "2Q", head, 0)
        self.put(head, "3QH", head, head, head, 0x101)
        self.put(selection, "3Q", selected, selected + 8, selected + 8)
        self.put(selected, "Q", blocks[1])
        self.summary_builds = 0
        self.call(BUILD_CACHE, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, selection),
                               (UC_X86_REG_R8, module)), count=400_000)
        assert not self.locked and self.summary_builds == self.get(state + 0x18, "Q")[0] == 1
        summary, = self.get(head + 8, "Q")
        assert self.get(summary + 0x20, "Q") == (callee,)
        assert all(expected_addresses)
        assert self.read_vector(summary + 0x48) == expected_addresses
        assert self.get(summary + 0x60, "B") == (base in ("RSP", "RBP"),)

        caller_blocks = self.read_tree(self.get(lifted, "Q")[0])
        entry_values = dict(zip((reg for reg in (base, index) if reg and reg != "RIP"),
                                self.read_vector(caller_blocks[blocks[0]] + 0x10), strict=True))
        local_value = 0
        if local_caller:
            instruction, = self.get(blocks[1], "Q")
            local_value, = (node for node in self.read_vector(caller_blocks[blocks[1]] + 0x10)
                            if self.get(node + 0x38, "Q") == (instruction,))
        expected_checks = []
        expected = True
        for _ in range((1 + paired) * (1 + repeated)):
            for reg in (base, index):
                if reg in ("", "RIP"):
                    continue
                if reg == local_callee:
                    expected = False
                    break
                expected_checks.append(local_value if reg == local_caller else entry_values[reg])
                if reg == local_caller:
                    expected = False
                    break
            if not expected:
                break
        self.checked_owners.clear()
        verdict = self.call(ADMIT, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, loop),
                                    (UC_X86_REG_R8, module)), count=400_000) & 0xFF
        assert verdict == expected
        assert self.checked_owners == expected_checks and not self.locked, (
            mode, size, store, paired, repeated,
            [self.read_string(value + 0x40) for value in self.checked_owners],
            [self.read_string(value + 0x40) for value in expected_checks],
        )
        return dict(cases=1, admitted=verdict, addresses=len(expected_addresses), frame_based=base in ("RSP", "RBP"),
                    checks=len(expected_checks), cache_reuses=repeated), dict(
            admitted=bool(verdict), stack_or_frame_base=base in ("RSP", "RBP"),
            collected_addresses=len(expected_addresses), shared_address=len(set(expected_addresses)) == 1,
            compared_caller_definitions=[self.read_string(value + 0x40) for value in expected_checks]
        )


def compare(probe):
    modes = ("external", "caller_base", "caller_index", "callee_base", "callee_index",
             "rip", "stack_base", "frame_base", "frame_assignment")
    totals, witnesses = Counter(), {}
    for mode, size, store, paired, repeated in product(modes, (1, 2), (False, True), (False, True), (False, True)):
        result, witness = probe.check_callee_addresses(mode, size, store, paired, repeated)
        totals.update(result)
        if size == 2 and store and paired and repeated:
            witnesses[mode] = witness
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerCalleeAddressProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
