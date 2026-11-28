"""Replay native dense register merges on fully visited predecessor lists."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_instruction_lift import VectorizerInstructionProbe
from .audit_intel_vectorizer_lift_state import RANGES as LIFT_RANGES
from .audit_intel_x86_shortening import map_ranges


RANGES = {
    "compare_predecessor_definitions": LIFT_RANGES["compare_register_values_from_predecessors"],
    "run_register_join_scan": LIFT_RANGES["find_and_materialize_register_merges"],
    "create_merge_value_and_link_incoming_definitions": (0x82E050, 0x82EB6D),
}
REGISTERS = {
    16: (("AX", "R8W"), ("CX", "R9W")),
    32: (("EAX", "R8D"), ("ECX", "R9D")),
    64: (("RAX", "R8"), ("RCX", "R9")),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x82C8AE, "cmp", "byte ptr [rcx + 0xe8], r12b"), (0x82C8C1, "cmp", "rbp, rcx"),
        (0x82EBF1, "call", "0x82e050"), (0x82E208, "mov", "byte ptr [r13 + 0x60], 1"),
        (0x82E36B, "mov", "qword ptr [r13 + 8], rbx"), (0x82E815, "mov", "r8, qword ptr [rcx + rdx*8]"),
        (0x82E9D8, "bt", "rax, rcx"), (0x82E9E2, "mov", "qword ptr [rax + r8*8], r13"),
        (0x82EA01, "bts", "rax, r8"), (0x82EAF9, "mov", "qword ptr [rcx + rdx*8], r13"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(address)
    return dict(ranges=ranges, fixtures=["decoded register instructions and ordered predecessor records",
                                         "compiler context and alias cache storage",
                                         "runtime allocation, copy, fill, and string length",
                                         "join with every predecessor already lifted"])


class VectorizerRegisterJoinProbe(VectorizerInstructionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def definitions(self, width, both_registers, first_address):
        return tuple(self.row(f"MOV{width}rr", first_address + i, *operands)
                     for i, operands in enumerate(REGISTERS.get(width, ())[:1 + both_registers]))

    def check_join(self, first_width, second_width, predecessors, both_registers, overwrite):
        before = self.definitions(first_width, both_registers, 0x110)
        after = self.definitions(second_width, both_registers, 0x120)
        join = (self.row("ADD64rr", 0x130, "RDX", "RAX", "RCX"),)
        if overwrite:
            join += (self.row("MOV64rr", 0x140, "RAX", "RDX"),)
        bodies = ((), before, after, join)
        edges = ((3,) * predecessors.count(0) + (1,), (3,) * predecessors.count(1) + (2,),
                 (3,) * predecessors.count(2), ())
        function, blocks, module, context, compiler_state = self.prepare_decoded_blocks(
            edges, ((), (0,), (1,), predecessors), bodies
        )
        result = self.run_native_lift(function, module, context)
        assert self.list_blocks(result + 0x18, blocks) == (0, 1, 2, 3)
        assert self.checked_joins == [blocks[3]]
        lifted = self.read_tree(self.get(result, "Q")[0])
        states = tuple(self.read_vector(lifted[block] + 0x40) for block in blocks)
        target = lifted[blocks[3]]
        phis = self.read_vector(result + 0xD0)
        nodes = self.read_vector(target + 0x10)
        assert nodes[:len(phis)] == phis[::-1] and len(nodes) == len(phis) + len(join)
        assert self.get(target + 0x12A, "B") == (0,)
        pending, = self.get(result + 0x28, "Q")
        assert self.get(pending, "Q") == (int(bool(phis)) << 3,)
        inputs = self.read_vector(target + 0x28)
        merge_by_register = {self.get(node + 0x110, "I")[0]: node for node in phis}
        expected_phis = []
        witnesses = []
        for slot, name in enumerate(("RAX", "RCX")):
            register = self.register_ids[name]
            prior = tuple(states[p][register] for p in predecessors)
            distinct = set(prior) - {states[0][register], 0}
            chosen = prior[-1]
            if len(distinct) > 1:
                chosen = merge_by_register[register]
                expected_phis.append(chosen)
                serial = len(before) + len(after) + len(expected_phis)
                assert self.get(chosen + 0x30, "Q") == (serial,)
                assert self.get(chosen + 0x60, "B") == (1,) and self.get(chosen + 0xE8, "B") == (0,)
                assert self.get(chosen + 0x28, "Q") == (target,)
                assert self.get(chosen + 0x110, "2I") == (register, register)
                assert self.get(chosen + 0x160, "Q") == (len(prior),)
                assert self.read_vector(chosen + 0x68) == tuple(blocks[p] for p in predecessors)
                assert self.read_vector(chosen + 0x1B8) == (register,) * len(prior)
                assert self.read_string(chosen + 0x40) == f"Inst{serial}_phi_{name}"
                slots, = self.get(chosen - 8, "Q")
                assert tuple(self.get(slots + i * 32, "Q")[0] for i in range(len(prior))) == prior
                assert self.get(chosen + 8, "Q") == self.get(prior[-1] + 8, "Q")
                witnesses.append(dict(name=self.read_string(chosen + 0x40),
                                      operands=[self.read_string(value + 0x40) for value in prior],
                                      type_offset=self.get(chosen + 8, "Q")[0] - compiler_state))
            assert inputs[register] == chosen
            consumer_slots, = self.get(nodes[len(phis)] - 8, "Q")
            assert self.get(consumer_slots + slot * 32, "Q") == (chosen,)
            assert states[3][register] == (nodes[-1] if overwrite and name == "RAX" else chosen)
        assert tuple(expected_phis) == phis
        return phis, witnesses


def compare(probe):
    totals, witnesses = Counter(), []
    for first, second, predecessors, both_registers, overwrite in product(
        (0, *REGISTERS), (0, *REGISTERS), ((1, 2), (2, 1), (1, 2, 0), (0, 2, 1, 2)), (False, True), (False, True),
    ):
        phis, example = probe.check_join(first, second, predecessors, both_registers, overwrite)
        totals.update(cases=1, joins_with_phis=bool(phis), phis=len(phis), incoming_links=len(phis) * len(predecessors))
        if first == 64 and second == 32 and both_registers and not overwrite:
            witnesses.append(dict(predecessor_order=predecessors, values=example))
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerRegisterJoinProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
