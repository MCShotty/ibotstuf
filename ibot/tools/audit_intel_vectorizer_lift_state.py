"""Replay block state propagation through the original lifting loop."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from .audit_intel_function_data import FunctionDataProbe
from .audit_intel_icp_live_transfer import RANGES as MASK_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_entry_values import VectorizerEntryValueProbe
from .audit_intel_vectorizer_lift_order import AFTER_COPY, START_LIFT, reference
from .audit_intel_x86_register_aliases import REGISTER_COUNT
from .audit_intel_x86_shortening import VTABLE, map_ranges


CONSTRUCT, CONSTRUCTED = 0x3476FD, 0x3478D7
FIRST_SWEEP_END = 0x82A66D
MERGE, SPARSE_REGISTER = 0x82EB70, 0x3A7150
RANGES = {
    "initialize_abstract_function": (CONSTRUCT, CONSTRUCTED),
    "lift_all_blocks_in_initial_order": (AFTER_COPY, FIRST_SWEEP_END),
    "prepare_block_from_predecessor_state": (0x8298C0, 0x829B8E),
    "lift_decoded_block_instructions": (0x827550, 0x827830),
    "find_and_materialize_register_merges": (MERGE, 0x82EC27),
    "compare_register_values_from_predecessors": (0x82C730, 0x82C8FA),
    "classify_sparse_register": (SPARSE_REGISTER, 0x3A715B),
}
SUPPORT = (MASK_RANGES["union_bits"], (0x290A00, 0x290AE7))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x82A604, "call", "0x291360"), (0x82A61A, "call", "0x8273c0"),
        (0x82A622, "mov", "dword ptr [rdi + 8], r14d"), (0x82A62F, "call", "0x8298c0"),
        (0x82A63F, "call", "0x827550"), (0x82A653, "call", "0x30e0b0"),
        (0x8299E7, "mov", "qword ptr [rsp + 0x30], r12"), (0x829B07, "mov", "byte ptr [r14 + 0x12a], 1"),
        (0x829B5A, "bts", "rax, r8"), (0x829B77, "call", "0x82eb70"),
        (0x82EBB6, "btr", "rax, r11"), (0x82EBDC, "call", "0x82c730"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(address)
    assert struct.unpack("<Q", read_rva(image, VTABLE + 0x300, 8))[0] == image.OPTIONAL_HEADER.ImageBase + SPARSE_REGISTER
    return dict(ranges=ranges, fixtures=["owned CFG and entry labels", "empty decoded instruction vectors",
                                         "compiler context storage and C runtime services",
                                         "stop before the deferred-state recovery sweep"])


class VectorizerLiftStateProbe(VectorizerEntryValueProbe):
    read_tree = FunctionDataProbe.read_tree

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(VTABLE + 0x300, "Q", SPARSE_REGISTER)
        self.checked_joins = []
        self.machine.hook_add(UC_HOOK_CODE, self.record_join_check, begin=MERGE, end=MERGE)

    def record_join_check(self, uc, address, size, data):
        block = uc.reg_read(UC_X86_REG_R8)
        self.checked_joins.append(self.get(block, "Q")[0])

    def run_until(self, start, end, registers=()):
        self.machine.reg_write(UC_X86_REG_RSP, self.stack_pointer)
        for register, value in registers:
            self.machine.reg_write(register, value)
        self.machine.emu_start(start, end, count=2_000_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == end, hex(start)

    def replay_lift(self, edges, order, extra, count):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.checked_joins.clear()
        incoming = tuple(tuple(src for src, successors in enumerate(edges) for dst in successors if dst == i)
                         for i in range(len(edges)))
        function, blocks = self.prepare_graph(edges, incoming, order, extra)
        module, context, compiler_state = self.prepare_register_context(count)
        self.put(function + 0xA0, "Q", context)
        for i, block in enumerate(blocks):
            self.put(block + 0x80, "I", i)
        self.run_until(CONSTRUCT, CONSTRUCTED)
        abstract, = self.get(self.stack_pointer + 0x40, "Q")
        registers = ((UC_X86_REG_RCX, abstract), (UC_X86_REG_RDX, context),
                     (UC_X86_REG_R8, function), (UC_X86_REG_R9, module))
        self.run_until(START_LIFT, FIRST_SWEEP_END, registers)

        ordered = reference(edges, order, extra, tuple(range(len(edges))), ((),) * len(edges))
        assert self.get(abstract + 0x188, "2Q") == (module, function)
        assert self.list_blocks(abstract + 0x18, blocks) == ordered
        roots = set(extra) | set(order[:1])
        assert self.get(abstract + 0x10, "Q") == (blocks[next(i for i in reversed(ordered) if i in roots)],)
        state = self.read_tree(self.get(abstract, "Q")[0])
        seed, expected, pending, checked = None, {}, [], []
        for ordinal, i in enumerate(ordered):
            block = state[blocks[i]]
            assert self.get(block, "QI") == (blocks[i], ordinal)
            assert self.get(block + 0x130, "Q") == (abstract,)
            predecessors = incoming[i]
            available = tuple(p for p in predecessors if p in expected)
            needs_merge = i not in roots and len(predecessors) > 1
            deferred = needs_merge and len(available) != len(predecessors)
            values = ()
            if i in roots:
                initial = self.read_vector(block + 0x28)
                if seed is None:
                    seed = initial
                    assert len(seed) == count and len(set(seed)) == count
                    for register, value in enumerate(seed):
                        self.check_value(value, register, compiler_state)
                values = seed
            elif len(predecessors) == 1:
                values = expected[predecessors[0]]
            elif needs_merge:
                eligible = tuple(p for p in available if p in roots or incoming[p])
                if eligible:
                    values = expected[eligible[-1]]
                if deferred:
                    pending.append(ordinal)
                else:
                    checked.append(i)
            assert self.read_vector(block + 0x28) == self.read_vector(block + 0x40) == values
            assert self.get(block + 0x12A, "B") == (deferred,)
            assert self.read_vector(block + 0x10) == ()
            expected[i] = values
        assert tuple(blocks[i] for i in checked) == tuple(self.checked_joins)
        assert self.get(abstract + 0x138, "Q") == (count,)
        mask, words, capacity = self.get(abstract + 0x28, "QII")
        assert words == (len(ordered) + 63) // 64 <= capacity
        assert self.get(abstract + 0x68, "I") == (len(ordered),)
        assert self.get(mask, f"{words}Q") == tuple(
            sum(1 << (i % 64) for i in pending if i // 64 == word) for word in range(words)
        )
        visited = {blocks[i] for i in ordered}
        assert set(state) == visited.union(
            blocks[p] for i in ordered if i not in roots and len(incoming[i]) > 1 for p in incoming[i]
        )
        assert all(lifted == 0 for node, lifted in state.items() if node not in visited)
        return ordered, pending, checked


def compare(probe):
    totals, witnesses = Counter(), []
    for mask, reverse, alternate in product(range(1 << 9), (False, True), (False, True)):
        edges = tuple(tuple(j for j in range(3) if mask & (1 << (i * 3 + j))) for i in range(3))
        order = (2, 1, 0) if reverse else (0, 1, 2)
        extra = (1,) if alternate else ()
        ordered, pending, checked = probe.replay_lift(edges, order, extra, 8)
        totals.update(cases=1, lifted_blocks=len(ordered), deferred_blocks=len(pending), checked_joins=len(checked))
    witness_graphs = (((1, 2), (3,), (3,), (4,), (4, 5), ()), ((1,), (3, 2), (3,), ()))
    for edges, count in product(witness_graphs, (0, 1, 64, REGISTER_COUNT)):
        ordered, pending, checked = probe.replay_lift(edges, tuple(range(len(edges))), (), count)
        totals.update(cases=1, lifted_blocks=len(ordered), deferred_blocks=len(pending), checked_joins=len(checked))
        witnesses.append(dict(registers=count, order=ordered, deferred_ordinals=pending, checked_joins=checked))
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLiftStateProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
