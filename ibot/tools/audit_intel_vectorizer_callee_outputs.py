"""Check the original vectorizer's callee output-register and write-list rules."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RDX

from .audit_intel_icp_index_vector import HEAP
from .audit_intel_icp_method_fetch import RANGES as VECTOR_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_split_exception_refresh import RANGES as TREE_RANGES
from .audit_intel_vectorizer_callee_registers import AbstractInstruction, AbstractRegisterProbe, RegisterValue
from .audit_intel_x86_shortening import VTABLE, map_ranges


EXPORTS, WRITES = 0x831CB0, 0x8320E0
RANGES = {
    "collect_register_outputs": (EXPORTS, 0x831FA4),
    "is_virtual_register": (0x3A7150, 0x3A715B),
    "collect_attached_uses": (0x82FF60, 0x830018),
    "follow_forwarding_values_to_uses": (0x82FDD0, 0x82FF60),
    "collect_write_values_in_order": (WRITES, 0x8321CB),
}
TEST_SENTINEL = (12, 7)


class Definition(NamedTuple):
    register: int
    users: tuple[int, ...] = ()
    forwarding: bool = False
    attached: bool = True
    ignored_use: bool = False
    write: bool = False
    write_value: int = 0
    inputs: tuple[RegisterValue, ...] = ()


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x831DC3, "cmp", "byte ptr [rbp + 0x60], 0"), (0x831DE7, "call", "qword ptr [rax + 0x300]"),
        (0x831E4E, "call", "0x82ff60"), (0x831E53, "cmp", "qword ptr [rsp + 0x30], 0"),
        (0x82FDDD, "mov", "rbx, qword ptr [r8 + 0x10]"), (0x82FEE2, "call", "0x82fdd0"),
        (0x82FEFD, "cmp", "byte ptr [rdi + 0x188], r12b"), (0x82FF16, "call", "0x2aaff0"),
        (0x832124, "cmp", "byte ptr [rax + 0x84], 0"), (0x832131, "mov", "rcx, qword ptr [rax + 0x180]"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    assert instructions[0x3A7150].operands[1].imm == 400
    body, = struct.unpack("<Q", read_rva(image, VTABLE + 0x300, 8))
    assert body - image.OPTIONAL_HEADER.ImageBase == 0x3A7150
    return dict(ranges=ranges, fixtures=["abstract definitions and use lists", "block and instruction order",
                                         "runtime allocation and copy"])


class AbstractOutputProbe(AbstractRegisterProbe):
    def __init__(self, image):
        super().__init__(image)
        code = (*RANGES.values(), TREE_RANGES["insert_visited_block"], (0x2AF150, 0x2AF1A5), (0x4AFDE0, 0x4AFEE4),
                VECTOR_RANGES["insert_fetch_pointer"])
        map_ranges(self.machine, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(VTABLE + 0x300, "Q", 0x3A7150)

    def prepare_definitions(self, definitions, layout, split):
        bodies = tuple(tuple(AbstractInstruction(definitions[index].inputs, output=definitions[index].register,
                                                  register_write=definitions[index].write) for index in group)
                       for group in layout)
        abstract, pointers = self.prepare_abstract(bodies, split)
        nodes = dict(zip((index for group in layout for index in group), pointers, strict=True))
        tags = self.reserve(8)
        for index, row in enumerate(definitions):
            pointer = nodes[index]
            self.put(pointer, "B", 0x1D)
            self.put(pointer + 0x28, "Q", tags if row.attached else 0)
            self.put(pointer + 0x60, "B", row.forwarding)
            self.put(pointer + 0x84, "B", row.write)
            self.put(pointer + 0x110, "I", row.register)
            self.put(pointer + 0x180, "QB", row.write_value, row.ignored_use)
            following = 0
            for user in reversed(row.users):
                record = self.reserve(0x20)
                self.put(record + 8, "3Q", following, 0, nodes[user])
                following = record
            self.put(pointer + 0x10, "Q", following)
        return abstract

    def replay_outputs(self, definitions, layout, split, capacity):
        self.heap_cursor, self.allocations = HEAP, {}
        abstract = self.prepare_definitions(definitions, layout, split)
        output = self.make_register_set()
        before = self.allocations.copy()
        self.call(EXPORTS, ((UC_X86_REG_RDX, abstract), (UC_X86_REG_R8, output)), count=150_000)
        exports = self.read_register_set(output)
        assert {pointer: size for pointer, size in self.allocations.items() if pointer in before} == before
        assert tuple(size for pointer, size in self.allocations.items() if pointer not in before) == (32,) * len(exports)
        vector = self.reserve(24)
        allocation = self.reserve(8 * capacity) if capacity else 0
        used = min(capacity, len(TEST_SENTINEL))
        if allocation:
            self.put(allocation, f"{used}Q", *TEST_SENTINEL[:used])
        self.put(vector, "3Q", allocation, allocation + 8 * used, allocation + 8 * capacity)
        self.call(WRITES, ((UC_X86_REG_RDX, vector), (UC_X86_REG_R8, abstract)), count=50_000)
        start, end, limit = self.get(vector, "3Q")
        assert start <= end <= limit
        if start != allocation and allocation:
            assert allocation not in self.allocations
        writes = self.get(start, f"{(end - start) // 8}Q") if start else ()
        return exports, writes


def has_visible_consumer(definitions, users):
    pending, visited = list(users), set()
    while pending:
        user = pending.pop()
        if user in visited:
            continue
        visited.add(user)
        row = definitions[user]
        if row.forwarding:
            pending.extend(row.users)
        elif row.attached and not row.ignored_use:
            return True
    return False


def reference(definitions, layout, eligible, capacity):
    registers = tuple(sorted({
        row.register for row in definitions
        if row.register in eligible and row.register != 0 and row.register < 400 and not row.forwarding
        and not has_visible_consumer(definitions, row.users)
    }))
    writes = (*TEST_SENTINEL[:capacity],
              *(definitions[index].write_value for group in layout for index in group if definitions[index].write))
    return registers, writes


def examples(probe):
    rax, eax, xmm0 = (probe.names.index(name) for name in ("RAX", "EAX", "XMM0"))
    root, other = Definition(rax, (1,), write=True, write_value=100), Definition(eax, write=True, write_value=100)
    forward = Definition(xmm0, (2,), forwarding=True, write=True)
    consumer = Definition(xmm0, write_value=33, write=True)
    return {
        "direct_use": (root, other, consumer),
        "ignored_use": (root, other._replace(ignored_use=True), consumer),
        "unattached_use": (root, other._replace(attached=False), consumer),
        "forwarded_use": (root, forward, consumer),
        "forwarded_ignored_use": (root, forward, consumer._replace(ignored_use=True)),
        "forwarding_cycle_with_leaf": (root, forward._replace(users=(1, 2)), consumer),
        "forwarding_cycle_without_leaf": (root, forward, forward._replace(users=(1,))),
        "duplicate_uses_and_writes": (root._replace(users=(1, 1, 2)), consumer, consumer),
        "duplicates_without_uses": (root._replace(users=()), other, root._replace(users=())),
    }


def compare(probe):
    totals, witnesses = Counter(), []
    for register, forwarding, write, split in product((*range(len(probe.names)), 399, 400, 0xFFFFFFFF),
                                                       (False, True), (False, True), (False, True)):
        definitions = (Definition(register, forwarding=forwarding, write=write, write_value=register),)
        actual = probe.replay_outputs(definitions, ((0,),), split, 0)
        assert actual == reference(definitions, ((0,),), probe.eligible, 0), (register, forwarding, write, split, actual)
        totals.update(register_cases=1, exported_registers=len(actual[0]), write_values=len(actual[1]))
    for (name, definitions), layout, split, capacity in product(examples(probe).items(),
            (((0, 1, 2),), ((2,), (), (0, 1))), (False, True), (0, 1, 4, 8)):
        actual = probe.replay_outputs(definitions, layout, split, capacity)
        assert actual == reference(definitions, layout, probe.eligible, capacity), (name, layout, split, capacity, actual)
        totals.update(use_graph_cases=1, exported_registers=len(actual[0]), write_values=len(actual[1]) - min(2, capacity))
        if len(layout) == 1 and not split and capacity == 0:
            witnesses.append(dict(case=name, exported=[probe.names[reg] for reg in actual[0]], writes=actual[1]))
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(AbstractOutputProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
