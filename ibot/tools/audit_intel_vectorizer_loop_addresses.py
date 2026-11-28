"""Replay native loop admission for lifted memory base definitions."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_loop_analysis import DISCOVER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_lift_memory import Address, VectorizerLiftMemoryProbe
from .audit_intel_x86_shortening import RETURN, map_ranges


ADMIT, LEAF_SET_READY = 0x340170, 0x3403A6
RANGES = {
    "admit_loop_with_invariant_memory_base": (ADMIT, 0x3409C9),
    "collect_memory_base_values": (0x82FC60, 0x82FDC3),
    "expand_phi_input_values": (0x82FA30, 0x82FC60),
    "read_loop_member_table": (0x291AB0, 0x291B2D),
}
SUPPORT = ((0x340110, ADMIT), (0x825EB0, 0x825F38))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x340353, "cmp", "byte ptr [rbx + 0x82], 0"), (0x34035C, "cmp", "byte ptr [rbx + 0x83], 0"),
        (0x340369, "mov", "rbx, qword ptr [rbx + 0xd8]"), (0x3403A1, "call", "0x82fc60"),
        (0x3403C4, "cmp", "byte ptr [rdx + 0xe8], 0"), (0x3403D7, "cmp", "dword ptr [rdx + 0x110], ecx"),
        (0x3403FD, "call", "0x291ab0"), (0x340424, "jne", "0x340957"),
        (0x82FCB7, "cmp", "byte ptr [rdi + 0x60], 0"), (0x82FD40, "call", "0x82fa30"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(address)
    return dict(ranges=ranges, fixtures=["decoded loop CFG and register definitions",
                                         "native natural-loop analysis and full native lift",
                                         "compiler constant and type caches",
                                         "memory-base path of loop admission"])


class VectorizerLoopAddressProbe(VectorizerLiftMemoryProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.dependencies = []
        self.machine.hook_add(UC_HOOK_CODE, self.record_leaves, begin=LEAF_SET_READY, end=LEAF_SET_READY)

    def record_leaves(self, uc, address, size, data):
        root, = self.get(uc.reg_read(UC_X86_REG_RBP) - 0x59, "Q")
        pending = [self.get(root + 8, "Q")[0]]
        leaves = set()
        while pending:
            node = pending.pop()
            if node == root:
                continue
            key, = self.get(node + 0x20, "Q")
            assert key not in leaves
            leaves.add(key)
            pending.extend((self.get(node, "Q")[0], self.get(node + 0x10, "Q")[0]))
        self.dependencies.append(leaves)

    def discover_loop(self, function, blocks, edges, head, latch):
        loop, = self.discover_loops(function, blocks, edges, ((head, latch),))
        return loop

    def discover_loops(self, function, blocks, edges, bounds):
        backedges = {latch: head for head, latch in bounds}
        members = {block for head, latch in bounds for block in range(head, latch + 1)}
        self.put(function + 0x410, "QII", *self.get(function + 0x3E0, "QII"))
        self.put(function + 0x1A8, "Qf", 1600, 1.0)
        for i, (block, successors) in enumerate(zip(blocks, edges, strict=True)):
            self.put(block + 0x98, "Q", 12800 if i in members else 1600)
            storage = self.reserve(max(16, 16 * len(successors)))
            self.put(block + 0x38, "QII", storage, len(successors), len(successors))
            for j, dst in enumerate(successors):
                self.put(storage + 16 * j, "2Q", 12000 if backedges.get(i) == dst else 1600, 0)
        self.call(DISCOVER, ((UC_X86_REG_RCX, function),), count=600_000)
        info, = self.get(function + 0xA8, "Q")
        loops = self.read_vector(info + 0x18)
        by_members = {self.read_vector(loop + 0x20): loop for loop in loops}
        assert len(loops) == len(bounds)
        return tuple(by_members[blocks[head:latch + 1]] for head, latch in bounds)

    def leaf_location(self, value, blocks):
        if self.get(value + 0xE8, "B") == (1,):
            return "entry"
        owner, = self.get(value + 0x28, "Q")
        block, = self.get(owner, "Q")
        return blocks.index(block)

    def check_loop(self, mode, size, store, preceding_access):
        prefix = ((1,), (3, 2), (3,), (4,)) if mode == "external_phi" else ((1,),)
        head = len(prefix)
        latch = head + size - 1
        edges = (*prefix, *((i + 1,) for i in range(head, latch)), (head, latch + 1), ())
        incoming = tuple(tuple(i for i, successors in enumerate(edges) for target in successors if target == j)
                         for j in range(len(edges)))
        function, blocks, module, context, compiler_state = self.prepare_decoded_blocks(
            edges, incoming, ((),) * len(edges)
        )
        self.seed_constants(module, context, compiler_state, ())
        bodies = [[] for _ in edges]
        expected = {"entry"}
        if mode in ("external_definition", "loop_phi"):
            bodies[0].append(self.row("MOV64rr", 0x100, "RBX", "R11"))
            expected = {0}
        if mode == "external_phi":
            bodies[1].append(self.row("MOV64rr", 0x110, "RBX", "RDI"))
            bodies[2].append(self.row("MOV64rr", 0x120, "RBX", "RSI"))
            expected = {1, 2}
        if mode in ("local_base", "earlier_loop_definition", "local_index"):
            name = "R8" if mode == "local_index" else "RBX"
            bodies[head].append(self.row("MOV64rr", 0x130, name, "R10"))
            if name == "RBX":
                expected = {head}
        if preceding_access:
            bodies[head].append(self.encode(Address("R12", "R13"), not store, 64, 0x140, {}))
        spec = Address("RBX", "R8")
        expressions = {}
        if mode == "rip":
            expressions["constant"] = self.symbolic_reference(self.reserve(0x30), 4)
            spec = Address("RIP", expression="constant")
        access_block = latch if mode == "earlier_loop_definition" else head
        bodies[access_block].append(self.encode(spec, store, 64, 0x150, expressions))
        if mode == "loop_phi":
            bodies[latch].append(self.row("MOV64rr", 0x160, "RBX", "R10"))
            expected.add(latch)
        for block, body in zip(blocks, bodies, strict=True):
            self.write_block_code(block, body, 0)
        lifted = self.run_native_lift(function, module, context, end=RETURN)
        loop = self.discover_loop(function, blocks, edges, head, latch)
        module_tree = self.reserve(0x60)
        put_address_tree(self, module_tree, ((function, lifted),), stride=0x30)
        self.put(module, "2Q", module_tree, 1)
        state = self.reserve(0x40)
        self.dependencies.clear()
        allocations = self.allocations.copy()
        admitted = self.call(ADMIT, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, loop),
                                    (UC_X86_REG_R8, module)), count=400_000) & 0xFF
        assert self.allocations == allocations
        assert len(self.dependencies) == 1 + preceding_access
        if preceding_access:
            assert {self.leaf_location(value, blocks) for value in self.dependencies[0]} == {"entry"}
        actual_leaves = {self.leaf_location(value, blocks) for value in self.dependencies[-1]}
        assert actual_leaves == expected, (mode, size, store, preceding_access, actual_leaves)
        expected_verdict = not any(block in range(head, latch + 1) for block in expected)
        assert admitted == expected_verdict
        begin, storage = self.get(loop + 0x38, "2Q")
        hashed = begin != storage
        assert not hashed or size > 8
        return dict(cases=1, admitted=admitted, checked_addresses=len(self.dependencies), hashed_membership=hashed), dict(
            admitted=bool(admitted), base_leaves=sorted(actual_leaves, key=str), loop_blocks=list(range(head, latch + 1))
        )


def compare(probe):
    modes = ("entry_seed", "external_definition", "local_base", "earlier_loop_definition", "loop_phi",
             "external_phi", "local_index", "rip")
    totals, witnesses = Counter(), {}
    for mode, size, store, preceding_access in product(modes, (1, 2, 9), (False, True), (False, True)):
        result, witness = probe.check_loop(mode, size, store, preceding_access)
        totals.update(result)
        if size == 2 and not store and not preceding_access:
            witnesses[mode] = witness
    assert totals["hashed_membership"] > 0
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLoopAddressProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
