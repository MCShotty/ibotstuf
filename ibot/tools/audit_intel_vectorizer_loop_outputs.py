"""Replay native checks on values produced inside a vectorizer loop."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_profile_call_graph import write_profile_call_symbols
from .audit_intel_vectorizer_induction_uses import CHECK as CHECK_INDUCTION, VectorizerInductionUseProbe
from .audit_intel_vectorizer_lift_calls import VectorizerLiftCallProbe
from .audit_intel_x86_shortening import RETURN, map_ranges


CHECK, CHECK_COUNT = 0x3409D0, 0x341074
RANGES = {
    "check_uses_of_loop_values_and_call_outputs": (CHECK, 0x3413DC),
    "resolve_callee_of_lifted_call": (0x825EB0, 0x825F38),
}
RETURNS = ("RAX", "RCX", "RDX", "ZMM0", "ZMM1")
EDGES, INCOMING = ((1,), (1, 2), ()), ((), (0, 1), (1,))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x340BD3, "cmp", "byte ptr [rcx + 0x80], 0"), (0x340BE0, "call", "0x825eb0"),
        (0x340C2A, "call", "qword ptr [rax + 0x630]"), (0x340D40, "cmp", "byte ptr [rax + 0xe8], 0"),
        (0x340E34, "call", "0x82ff60"), (0x340EC1, "call", "0x291ab0"),
        (0x341002, "cmp", "qword ptr [rsp + 0x58], 0"), (CHECK_COUNT, "cmp", "qword ptr [rsp + 0x48], 2"),
        (0x341147, "cmp", "byte ptr [rcx + 0x60], 0"), (0x341181, "call", "0x82ff60"),
        (0x3411F2, "je", "0x341383"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(address)
    return dict(ranges=ranges, fixtures=["decoded caller/callee and ordinary induction loops",
                                         "native lift, loop construction, use walk, and induction output sets",
                                         "symbol registry, compiler constants, and storage",
                                         "run the original loop output gate"])


class VectorizerLoopOutputProbe(VectorizerInductionUseProbe, VectorizerLiftCallProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.used_outputs = []
        self.machine.hook_add(UC_HOOK_CODE, self.record_return_count, begin=CHECK_COUNT, end=CHECK_COUNT)

    def record_return_count(self, uc, address, size, data):
        count, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x48, "Q")
        self.used_outputs.append(count)

    def empty_set(self):
        handle, head = self.reserve(16), self.reserve(0x28)
        self.put(handle, "2Q", head, 0)
        self.put(head, "3QH", head, head, head, 0x101)
        return handle

    def publish_functions(self, module, entries):
        registry = self.reserve(0x30 * (len(entries) + 1))
        put_address_tree(self, registry, entries, stride=0x30)
        self.put(module, "2Q", registry, len(entries))

    def run_output_check(self, loop, module, updates):
        self.used_outputs.clear()
        allocations = self.allocations.copy()
        verdict = self.call(CHECK, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, loop), (UC_X86_REG_R8, module),
                                    (UC_X86_REG_R9, updates)), count=500_000) & 255
        assert self.allocations == allocations and not self.locked
        return verdict

    def check_call_outputs(self, consumed, inside, internal):
        function, blocks, module, self.context, _ = self.prepare_decoded_blocks(EDGES, INCOMING, ((), (), ()))
        self.states_after_call.clear()
        self.resolved = 0
        callee, owners = self.prepare_graph(((),), ((),), (0,), ())
        self.put(callee + 0xA0, "Q", self.context)
        definitions = tuple(self.row(*self.move_args(name, 0x200 + i)) for i, name in enumerate((*RETURNS, "RBX")))
        suffix = (self.row("MOV64rr", 0x210, "R11", internal),) if internal else ()
        self.write_block_code(owners[0], (*definitions, *suffix), 0)
        lifted_callee = self.run_native_lift(callee, module, self.context, end=RETURN)
        self.publish_functions(module, ((callee, lifted_callee),))
        symbol, = write_profile_call_symbols(self, self.context, (callee,), (0,))
        call = Row("CALL64pcrel32", 0x100, ((SYMBOL, self.symbolic_reference(symbol, 0)),))
        uses = tuple(
            self.row("VMOVAPSZrr", 0x110 + i, f"ZMM{i + 8}", name)
            if name.startswith("ZMM") else self.row("MOV64rr", 0x110 + i, f"R{i + 11}", name)
            for i, name in enumerate(consumed)
        )
        self.write_block_code(blocks[1], (call, *uses) if inside else (call,), 0)
        self.write_block_code(blocks[2], () if inside else uses, 0)
        lifted = self.run_native_lift(function, module, self.context, end=RETURN)
        self.publish_functions(module, ((callee, lifted_callee), (function, lifted)))
        loop = self.discover_loop(function, blocks, EDGES, 1, 1)
        admitted = self.run_output_check(loop, module, self.empty_set())
        checked = inside or not consumed
        checked = checked and internal != "RBX"
        used = len(set(consumed).union((internal,) if internal else ()))
        assert self.used_outputs == ([used] if checked else [])
        assert admitted == (checked and used <= 2)
        return dict(call_cases=1, admitted_calls=admitted, output_count_checks=len(self.used_outputs),
                    counted_return_values=sum(self.used_outputs))

    def check_ordinary_outputs(self, recurrence_escapes, ordinary_consumer, provide_updates):
        function, blocks, module, context, compiler_state = self.prepare_decoded_blocks(
            EDGES, INCOMING, ((), (), ())
        )
        self.seed_constants(module, context, compiler_state, ())
        counter = (REGISTER, self.register_ids["RAX"])
        entry = self.row("XOR64rr", 0x200, "RAX", "RAX", "RAX")
        step = Row("ADD64ri8", 0x220, (counter, counter, (IMMEDIATE, 1)))
        local = self.row("MOV64rr", 0x210, "RBX", "RDX")
        ordinary_use = self.row("MOV64rr", 0x230, "R12", "RBX")
        in_loop = (local, step, ordinary_use) if ordinary_consumer == "inside" else (local, step)
        exit_block = (self.row("MOV64rr", 0x240, "R13", "RAX"),) if recurrence_escapes else ()
        if ordinary_consumer == "outside":
            exit_block += (ordinary_use,)
        for block, body in zip(blocks, ((entry,), in_loop, exit_block), strict=True):
            self.write_block_code(block, body, 0)
        lifted = self.run_native_lift(function, module, context, end=RETURN)
        self.publish_functions(module, ((function, lifted),))
        loop = self.discover_loop(function, blocks, EDGES, 1, 1)
        updates, counter_set = self.empty_set(), self.empty_set()
        if provide_updates:
            self.put(self.stack_pointer + 0x28, "Q", updates)
            assert self.call(CHECK_INDUCTION, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, loop), (UC_X86_REG_R8, module),
                                              (UC_X86_REG_R9, counter_set)), count=500_000) & 0xFF == 1
            assert self.get(updates + 8, "Q") == (1,)
        admitted = self.run_output_check(loop, module, updates)
        assert self.used_outputs == []
        assert admitted == (ordinary_consumer != "outside" and (not recurrence_escapes or provide_updates))
        return dict(ordinary_cases=1, admitted_ordinary=admitted)


def compare(probe):
    totals, witnesses = Counter(), []
    consumers = ((), ("RAX",), ("RCX", "RDX"), ("RAX", "ZMM0", "ZMM1"), RETURNS)
    for consumed, inside, internal in product(consumers, (False, True), ("", "RAX", "RBX")):
        result = probe.check_call_outputs(consumed, inside, internal)
        totals.update(result)
        if inside and (consumed or internal):
            witnesses.append(dict(consumed=consumed, internal_use=internal, admitted=bool(result["admitted_calls"]),
                                  counted_values=probe.used_outputs.copy()))
    for recurrence_escapes, ordinary_consumer, provide_updates in product(
        (False, True), ("unused", "inside", "outside"), (False, True),
    ):
        totals.update(probe.check_ordinary_outputs(recurrence_escapes, ordinary_consumer, provide_updates))
    return dict(totals=dict(totals), call_witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLoopOutputProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
