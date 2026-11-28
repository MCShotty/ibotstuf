"""Replay CFG branch repair and encode the repaired packed-load fixtures."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

from capstone import CS_ARCH_X86, CS_GRP_JUMP, CS_MODE_64, Cs
from capstone.x86 import X86_REG_RAX
import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RIP

from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_ntstore_loop import encode_graph
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_lowering_registers import VectorizerLoweringRegisterProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import RETURN, VTABLE, map_ranges


REPAIR = 0x2A71B0
RANGES = {
    "repair_function_branches_from_successors_and_layout": (REPAIR, 0x2A75AA),
    "dispatch_branch_repair_for_eligible_functions": (0x331480, 0x33155E),
}
CODE = ((0x3AD000, 0x3AE000),)
METHODS = {VTABLE + slot: rva for slot, rva in ((0x58, 0x39A0F0), (0x800, 0x3ADE10), (0x910, 0x3AE200))}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, target in ((0x2A72C8, 0x2C37C0), (0x2A74AF, 0x2AD040), (0x2A756A, 0x2C4380), (0x3314CD, REPAIR)):
        assert (instructions[site].mnemonic, instructions[site].op_str) == ("call", hex(target))
    for slot, rva in METHODS.items():
        assert unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + rva,)
    return dict(ranges=ranges, builder_methods=METHODS, fixtures=[
        "original forward-lowered CFG with the supplied register count",
        "call the original per-function branch repair worker directly",
        "encode packed-load fixtures with the original x86 emitter and supplied block alignment",
    ])


class VectorizerLoweringBranchProbe(VectorizerLoweringRegisterProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *CODE), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for slot, rva in METHODS.items():
            map_ranges(self.machine, image, ((slot, slot + 8),), UC_PROT_READ, reuse_pages=True)
            self.put(slot, "Q", rva)

    def check_repair(self, load, size, taken_exit):
        _, witness = self.check_registers(load, size, -3, taken_exit)
        blocks = self.pointer_vector(self.function + 0x3E0)
        target = self.reserve(0x40)
        self.put(target + 0x20, "I", 0x26)
        self.put(self.context + 0x380, "Q", target)
        self.call(REPAIR, ((UC_X86_REG_RCX, self.function),), count=100_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN and not self.locked
        assert self.pointer_vector(self.function + 0x3E0) == self.pointer_vector(self.function + 0x410) == blocks
        after = self.describe_graph(blocks, ())
        before = witness["graph"]
        restored, join, bypass, setup, vector = range(len(blocks) - 5, len(blocks))
        first, exit_index = restored - 1, restored - 2
        updated = {0: (bypass, 6), first: (join, 5), vector: (first, 4)}
        if taken_exit:
            updated[size] = (1, 5)
        reversed_edges = {first, size} if taken_exit else {first}
        added = {0: setup, restored: exit_index, join: 1, bypass: join, vector: vector}
        for i, (count, rows, successors, predecessors) in enumerate(before):
            if i in updated:
                destination, condition = updated[i]
                assert rows[-1].opcode == "JCC_1"
                rows = (*rows[:-1], rows[-1]._replace(operands=((SYMBOL, destination), (IMMEDIATE, condition))))
            if i in added:
                rows = (*rows, Row("JMP_1", 0, ((SYMBOL, added[i]),)))
            if i in reversed_edges:
                successors = successors[::-1]
            assert after[i] == (count, rows, successors, predecessors)
        return dict(repairs=1, new_jumps=len(added), rewritten_conditions=len(reversed_edges),
                    redirected_conditionals=len(updated)), dict(load=load, loop_blocks=size, taken_exit=taken_exit, graph=after)


def compare(probe):
    totals, witnesses = Counter(), []
    encoder = EmissionProbe(probe.image)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    for load, size, taken_exit in product(("MOV64rm", "VMOVSSrm"), (1, 2), (False, True)):
        counts, witness = probe.check_repair(load, size, taken_exit)
        totals.update(counts)
        if load == "VMOVSSrm":
            graph = witness["graph"]
            layout, decoded, _ = encode_graph(graph, encoder, decoder, probe.opcodes)
            guard = decoded[0][-3]
            assert guard.mnemonic == "cmp" and guard.operands[0].reg == X86_REG_RAX and guard.operands[1].imm == 8
            branches = []
            for i, ((_, rows, successors, _), block) in enumerate(zip(graph, decoded, strict=True)):
                for row, instruction in zip(rows, block, strict=True):
                    if instruction.group(CS_GRP_JUMP):
                        target, = (value for kind, value in row.operands if kind == SYMBOL)
                        assert target in {edge[0] for edge in successors} and instruction.operands[0].imm == layout[target]
                        branches.append((i, target, instruction.address, instruction.mnemonic, bytes(instruction.bytes).hex()))
            assert len(branches) == 9
            witness.update(layout=layout, branch_encodings=branches, guard_register="RAX")
            totals.update(encoded_graphs=1, encoded_branches=len(branches))
        if size == 1:
            witnesses.append(witness)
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLoweringBranchProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
