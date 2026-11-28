"""Replay the full native lift through function output collection."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ

from .audit_intel_icp_live_transfer import WORD_COUNT, words
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_deferred_joins import SETTLED, VectorizerDeferredJoinProbe
from .audit_intel_vectorizer_lift_order import reference
from .audit_intel_x86_register_aliases import REGISTER_COUNT
from .audit_intel_x86_shortening import RETURN, VTABLE, map_ranges


RETURN_MASK = 0x39FC90
RETURN_REGISTERS = (51, 54, 56, 247, 248)
RANGES = {
    "collect_and_merge_values_on_function_exits": (SETTLED, 0x82B0C0),
    "select_export_registers": (RETURN_MASK, 0x39FCD9),
    "associate_memory_instructions_after_lifting": (0x829410, 0x829606),
}
REGISTER_MOVES = {
    "RAX": (("MOV32rr", "EAX", "R8D"), ("MOV64rr", "RAX", "R8")),
    "RCX": (("MOV32rr", "ECX", "R8D"), ("MOV64rr", "RCX", "R8")),
    "RDX": (("MOV32rr", "EDX", "R8D"), ("MOV64rr", "RDX", "R8")),
    "RBX": (("MOV32rr", "EBX", "R8D"), ("MOV64rr", "RBX", "R8")),
    "ZMM0": (("VMOVAPSrr", "XMM0", "XMM2"), ("VMOVAPSYrr", "YMM0", "YMM2")),
    "ZMM1": (("VMOVAPSrr", "XMM1", "XMM2"), ("VMOVAPSZrr", "ZMM1", "ZMM2")),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x82A738, "cmp", "dword ptr [rax + 0x30], 0"), (0x82A9C9, "cmp", "r14, qword ptr [rcx + rsi*8]"),
        (0x82AA46, "mov", "byte ptr [rsi + 0x60], 1"), (0x82AC6D, "mov", "qword ptr [rsi + 8], rax"),
        (0x82ACF7, "mov", "byte ptr [rsi + 0x178], 1"), (0x82AE7F, "call", "0x365530"),
        (0x82AEC8, "call", "qword ptr [rax + 0x630]"), (0x82AF4D, "cmp", "byte ptr [rcx + 0xe8], 0"),
        (0x82B012, "call", "0x829410"), (0x82B08D, "ret", ""),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(address)
    base = image.OPTIONAL_HEADER.ImageBase
    assert struct.unpack("<Q", read_rva(image, VTABLE + 0x630, 8)) == (base + RETURN_MASK,)
    return dict(ranges=ranges, fixtures=["decoded register moves and supplied CFG adjacency",
                                         "compiler context and alias cache storage",
                                         "runtime allocation, copy, fill, and string length",
                                         "full lift return, with no decoded memory operations"])


class VectorizerLiftExitProbe(VectorizerDeferredJoinProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(VTABLE + 0x630, "Q", RETURN_MASK)
        self.return_mask_calls = 0
        self.machine.hook_add(UC_HOOK_CODE, self.record_return_mask, begin=RETURN_MASK, end=RETURN_MASK)

    def record_return_mask(self, uc, address, size, data):
        self.return_mask_calls += 1

    def check_exits(self, edges, bodies):
        incoming = tuple(tuple(i for i, successors in enumerate(edges) for dst in successors if dst == j)
                         for j in range(len(edges)))
        function, blocks, module, context, compiler_state = self.prepare_decoded_blocks(edges, incoming, bodies)
        self.return_mask_calls = 0
        abstract = self.run_native_lift(function, module, context, end=RETURN)
        expected_order = reference(edges, tuple(range(len(edges))), (), (0,) * len(edges), ((),) * len(edges))
        assert self.list_blocks(abstract + 0x18, blocks) == expected_order
        outputs = self.read_vector(abstract + 0xB8)
        phis = self.read_vector(abstract + 0xE8)
        assert self.return_mask_calls == bool(blocks)
        if not blocks:
            assert outputs == phis == ()
            return dict(cases=1, empty_functions=1), {}
        tree = self.read_tree(self.get(abstract, "Q")[0])
        exits = tuple(i for i in expected_order if not edges[i])
        sources = exits or expected_order[-1:]
        end_values = tuple(self.read_vector(tree[blocks[i]] + 0x40) for i in sources)
        assert len(outputs) == REGISTER_COUNT
        expected_phis, phi_inputs = [], []
        for register, values in enumerate(zip(*end_values, strict=True)):
            chosen = outputs[register]
            if len(set(values)) == 1:
                assert chosen == values[0]
                continue
            expected_phis.append(chosen)
            assert self.get(chosen + 0x60, "B") == (1,) and self.get(chosen + 0x178, "B") == (1,)
            assert self.get(chosen + 0x28, "Q") == (0,)
            assert self.get(chosen + 0x110, "2I") == (register, register)
            assert self.read_string(chosen + 0xF0) == self.names[register]
            assert self.read_vector(chosen + 0x68) == tuple(blocks[i] for i in sources)
            assert self.read_vector(chosen + 0x1B8) == (register,) * len(values)
            assert tuple(self.get(slot, "Q")[0] for slot in self.operand_slots(chosen)) == values
            assert self.get(chosen + 8, "Q") == self.get(values[-1] + 8, "Q")
            phi_inputs.append(dict(register=self.names[register],
                                   values=[self.read_string(value + 0x40) for value in values],
                                   result_type=self.get(chosen + 8, "Q")[0] - compiler_state))
        assert tuple(expected_phis) == phis
        mask, = self.get(abstract + 0x70, "Q")
        assert self.get(abstract + 0xB0, "I") == (REGISTER_COUNT,)
        registers = tuple(i for i in RETURN_REGISTERS if not self.get(outputs[i] + 0xE8, "B")[0])
        assert self.get(mask, f"{WORD_COUNT}Q") == words(registers)
        return dict(cases=1, exit_blocks=len(exits), fallback_functions=not exits, exit_merges=len(phis),
                    register_exports=len(registers), predecessor_links=len(phis) * len(sources)), dict(
            exit_order=exits, export_names=[self.names[i] for i in registers], exit_merges=phi_inputs
        )


def compare(probe):
    totals, witnesses = Counter(), {}

    def instruction(forms, variant, address):
        if not variant:
            return ()
        opcode, destination, source = forms[variant - 1]
        return (probe.row(opcode, address, destination, source),)

    for name, entry, left, right, third in product(REGISTER_MOVES, (0, 1), range(3), range(3), (False, True)):
        forms = REGISTER_MOVES[name]
        bodies = (instruction(forms, entry, 0x100), instruction(forms, left, 0x110), instruction(forms, right, 0x120))
        if third:
            bodies += ((),)
        edges = (tuple(range(1, len(bodies))),) + ((),) * (len(bodies) - 1)
        result, witness = probe.check_exits(edges, bodies)
        totals.update(result)
        if (entry, left, right, third) == (0, 1, 2, True):
            witnesses[name] = witness
    for name, entry, terminal in product(REGISTER_MOVES, (0, 1), (False, True)):
        forms = REGISTER_MOVES[name]
        bodies = (instruction(forms, entry, 0x100), instruction(forms, 2, 0x110))
        result, _ = probe.check_exits(((1,), () if terminal else (0,)), bodies)
        totals.update(result)
    result, _ = probe.check_exits((), ())
    totals.update(result)
    return dict(totals=dict(totals), return_registers=[probe.names[i] for i in RETURN_REGISTERS], witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLiftExitProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
