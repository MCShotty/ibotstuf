"""Replay the four native checks that filter selected vectorization loops."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R12, UC_X86_REG_RBP, UC_X86_REG_RDI,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_loop_outputs import VectorizerLoopOutputProbe
from .audit_intel_x86_shortening import RETURN, map_ranges


FILTER, EMPTY, SURVIVORS = 0x3479A2, 0x347BCD, 0x347BF2
MOVE_SUFFIX, PHI_LEAVES, PHI_USES = 0x347B06, 0x342639, 0x34274F
GATES = {0x340170: "memory_bases", 0x341740: "counter_uses", 0x3409D0: "loop_outputs", 0x3423E0: "carried_phis"}
RANGES = {
    "filter_selected_loop_heads": (FILTER, EMPTY),
    "check_unselected_loop_carried_phis": (0x3423E0, 0x3429C5),
    "check_equal_phi_inputs": (0x825E20, 0x825EB0),
}
MODES = {"eligible": 4, "local_base": 1, "copied_counter": 2, "escaping_output": 3, "live_phi": 4, "dead_phi": 4}
ACCEPTED = {"eligible", "dead_phi"}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x347A45, "call", "0x340170"), (0x347ABC, "call", "0x341740"),
        (0x347AD3, "call", "0x3409d0"), (0x347AEA, "call", "0x3423e0"),
        (0x347AF1, "jne", "0x347af9"), (MOVE_SUFFIX, "call", "0x172c760"),
        (0x347B0B, "sub", "r12, 8"), (0x347BCB, "jne", "0x347bf2"),
        (0x3425FB, "call", "0x825e20"), (PHI_LEAVES, "call", "0x82fc60"),
        (PHI_USES, "call", "0x82ff60"), (0x3427AC, "jne", "0x34292c"),
        (0x3429B8, "mov", "al, 1"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["decoded function with disjoint natural loops",
                                         "original lift and natural-loop construction",
                                         "supplied selection vector and runtime storage and copy services",
                                         "stop at the original empty or surviving selection branch"])


class VectorizerLoopFilterProbe(VectorizerLoopOutputProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.gates, self.moves, self.phis = [], [], []
        for site in GATES:
            self.machine.hook_add(UC_HOOK_CODE, self.record_gate, begin=site, end=site)
        for site in (PHI_LEAVES, PHI_USES):
            self.machine.hook_add(UC_HOOK_CODE, self.record_phi, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.record_move, begin=MOVE_SUFFIX, end=MOVE_SUFFIX)
        self.machine.hook_add(UC_HOOK_CODE, self.stop_empty, begin=EMPTY, end=EMPTY)

    def record_gate(self, uc, address, size, data):
        self.gates.append((uc.reg_read(UC_X86_REG_RDX), GATES[address]))

    def record_phi(self, uc, address, size, data):
        phi = uc.reg_read(UC_X86_REG_R8)
        register, = self.get(phi + 0x110, "I")
        self.phis.append(("leaves" if address == PHI_LEAVES else "uses", register))

    def record_move(self, uc, address, size, data):
        self.moves.append(uc.reg_read(UC_X86_REG_R8))

    def stop_empty(self, uc, address, size, data):
        uc.emu_stop()

    def prepare_filter_function(self, modes, size, store):
        bounds = tuple((i * (size + 1) + 1, (i + 1) * (size + 1) - 1) for i in range(len(modes)))
        backedges = {latch: head for head, latch in bounds}
        count = len(modes) * (size + 1) + 1
        edges = tuple((backedges[i], i + 1) if i in backedges else (i + 1,) for i in range(count - 1)) + ((),)
        incoming = tuple(tuple(i for i, successors in enumerate(edges) if target in successors) for target in range(count))
        function, blocks, module, context, compiler_state = self.prepare_decoded_blocks(edges, incoming, ((),) * count)
        self.seed_constants(module, context, compiler_state, (4,))
        rax, r14 = ((REGISTER, self.register_ids[name]) for name in ("RAX", "R14"))
        bodies = [[] for _ in blocks]
        for mode, (head, latch) in zip(modes, bounds, strict=True):
            loc = 0x100 + 16 * head
            prefix, body, end, after = bodies[head - 1], bodies[head], bodies[latch], bodies[latch + 1]
            prefix.append(self.row("XOR64rr", loc, "RAX", "RAX", "RAX"))
            if mode == "local_base":
                body.append(self.row("MOV64rr", loc + 1, "RBX", "R10"))
            body.extend(row._replace(location=loc + 2) for row in self.uses_of_counter("store_index" if store else "load_index"))
            if mode == "copied_counter":
                body.append(self.row("MOV64rr", loc + 3, "R13", "RAX"))
            end.append(Row("ADD64ri8", loc + 4, (rax, rax, (IMMEDIATE, 1))))
            if mode == "escaping_output":
                end.append(self.row("MOV64rr", loc + 5, "R11", "RCX"))
                after.append(self.row("MOV64rr", loc + 6, "R13", "R11"))
            if mode in ("live_phi", "dead_phi"):
                prefix.append(self.row("MOV64rr", loc + 7, "R14", "R15"))
                end.append(Row("ADD64ri8", loc + 8, (r14, r14, (IMMEDIATE, 1))) if mode == "live_phi"
                           else self.row("MOV64rr", loc + 8, "R14", "R10"))
        for block, rows in zip(blocks, bodies, strict=True):
            self.write_block_code(block, rows, 0)
        lifted = self.run_native_lift(function, module, context, end=RETURN)
        self.publish_functions(module, ((function, lifted),))
        loops = self.discover_loops(function, blocks, edges, bounds)
        heads = tuple(blocks[head] for head, _ in bounds)
        return function, module, heads, loops

    def run_filter(self, function, module, heads):
        state, vector = self.reserve(0x40), self.reserve(max(8, 8 * len(heads)))
        end = vector + 8 * len(heads)
        self.put(vector, f"{len(heads)}Q", *heads)
        stack = self.stack_pointer - 0x538
        frame = stack + 0x100
        self.machine.mem_write(stack, bytes(0x550))
        self.put(stack + 0x38, "Q", state)
        self.put(frame - 0x40, "Q", function)
        self.put(frame - 0x70, "3Q", vector, end, end)
        for register, value in ((UC_X86_REG_RSP, stack), (UC_X86_REG_RBP, frame), (UC_X86_REG_RDI, module)):
            self.machine.reg_write(register, value)
        self.gates.clear()
        self.moves.clear()
        self.phis.clear()
        allocations = self.allocations.copy()
        self.machine.emu_start(FILTER, SURVIVORS, count=1_000_000)
        remaining = (self.machine.reg_read(UC_X86_REG_R12) - vector) // 8
        assert 0 <= remaining <= len(heads)
        assert self.machine.reg_read(UC_X86_REG_RIP) == (SURVIVORS if remaining else EMPTY)
        assert self.allocations == allocations and not self.locked
        return self.get(vector, f"{remaining}Q")

    def check_filter(self, modes, size, store, order):
        function, module, heads, loops = self.prepare_filter_function(modes, size, store)
        remaining = self.run_filter(function, module, tuple(heads[i] for i in order))
        expected = tuple(heads[i] for i in order if modes[i] in ACCEPTED)
        assert remaining == expected, (modes, size, store, order, remaining, expected)
        assert self.gates == [(loops[i], gate) for i in order for gate in tuple(GATES.values())[:MODES[modes[i]]]]
        dropped = [position for position, i in enumerate(order) if modes[i] not in ACCEPTED]
        assert self.moves == [8 * (len(order) - 1 - position) for position in dropped]
        counts = Counter(self.phis)
        r14 = self.register_ids["R14"]
        tested_phis = sum(modes[i] in ("live_phi", "dead_phi") for i in order)
        assert counts["leaves", r14] == counts["uses", r14] == tested_phis, (modes, size, self.phis)
        assert counts["leaves", self.register_ids["RAX"]] == 0
        return dict(cases=1, candidates=len(order), surviving=len(remaining), deleted=len(dropped),
                    gate_calls=len(self.gates), moved_entries=sum(self.moves) // 8, checked_extra_phis=tested_phis), dict(
            selected=[modes[i] for i in order], surviving=[modes[heads.index(head)] for head in remaining],
            gate_order=[gate for _, gate in self.gates], moved_bytes=self.moves.copy(), checked_extra_phis=tested_phis,
        )


def compare(probe):
    totals, witnesses = Counter(), {}
    for mode, size, store in product(MODES, (1, 2, 9), (False, True)):
        result, witness = probe.check_filter((mode,), size, store, (0,))
        totals.update(result)
        if size == 1 and not store:
            witnesses[mode] = witness
    cases = (
        ((), ()), (("eligible",), ()),
        (("local_base", "eligible", "live_phi", "dead_phi", "copied_counter"), (0, 1, 2, 3, 4)),
        (("eligible", "escaping_output", "dead_phi", "local_base", "copied_counter"), (3, 2, 1, 0, 4)),
        (("live_phi", "escaping_output", "copied_counter", "local_base"), (3, 1, 2, 0)),
    )
    for i, (modes, order) in enumerate(cases):
        result, witnesses[f"selection_{i}"] = probe.check_filter(modes, 1, False, order)
        totals.update(result)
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLoopFilterProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
