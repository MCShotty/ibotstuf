"""Replay the original vectorizer's forward and reverse CFG grouping."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.vectorization import collect_abstract_groups
from .audit_intel_function_emission_order import RANGES as KEY_RANGES
from .audit_intel_icp_index_vector import TEMP_LABEL
from .audit_intel_inline_clone_worker import ALIGNED_ALLOCATE, InlineCloneProbe
from .audit_intel_inline_traversal import ALLOCATION_FREE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_candidates import COLLECT_ABSTRACT, RANGES as CANDIDATE_RANGES
from .audit_intel_x86_shortening import MASK64, map_ranges


DESTROY_GROUPS = CANDIDATE_RANGES["destroy_abstract_candidates"][0]
RANGES = {
    "group_blocks_by_postorder": (COLLECT_ABSTRACT, 0x33F44D),
    "initialize_block_index": (0x349970, 0x3499A9),
    "lookup_or_insert_block_flag": (0x3499B0, 0x349A88),
    "end_of_owned_blocks": (0x338370, 0x338389),
    "is_function_entry": (0x2C5210, 0x2C529B),
    "lookup_or_insert_postorder_block": (0x291360, 0x291449),
    "lookup_or_insert_block_postorder": KEY_RANGES["insert_order_tree_key"],
}
SUPPORT = (
    (0x270000, 0x2B8000), (0xA0CC0, 0xA0E7B), (0x34C000, 0x34C1EB),
    (0x34CB60, 0x34CC10), (0x34CC10, 0x34CD10),
    CANDIDATE_RANGES["destroy_opcode_tree"], CANDIDATE_RANGES["destroy_abstract_candidates"],
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x33E543, "cmp", "dword ptr [rsi + 0x20], r12d"), (0x33E54C, "call", "0x2c5210"),
        (0x33E5ED, "mov", "rbx, qword ptr [rcx + 0x28]"), (0x33E724, "inc", "qword ptr [rbp + 0x77]"),
        (0x33E833, "mov", "byte ptr [rcx + 0x28], r12b"), (0x33E851, "sub", "r13, 1"),
        (0x33ED77, "mov", "r14, qword ptr [r13 + 0x18]"), (0x33F212, "add", "qword ptr [r15 + 8], 0x18"),
        (0x33F224, "call", "0x34c000"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["decoded adjacency and owned order", "alternate-entry map and destination vector",
                                         "runtime allocation and copy services"])


def install_abstract_groups(probe, image):
    map_ranges(probe.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    for site in (ALIGNED_ALLOCATE, ALLOCATION_FREE, TEMP_LABEL):
        probe.machine.mem_write(site, b"\xc3")


def read_groups(probe, output, blocks):
    start, end, limit = probe.get(output, "3Q")
    assert start <= end <= limit and (end - start) % 24 == 0
    groups = []
    for row in range(start, end, 24):
        begin, finish, capacity = probe.get(row, "3Q")
        assert begin <= finish <= capacity and (finish - begin) % 8 == 0
        members = probe.get(begin, f"{(finish - begin) // 8}Q") if begin else ()
        groups.append(tuple(blocks.index(block) for block in members))
    return tuple(groups)


class VectorizerAbstractProbe(InlineCloneProbe):
    def __init__(self, image):
        super().__init__(image)
        install_abstract_groups(self, image)

    def prepare_graph(self, outgoing, incoming, order, additional_entries):
        function = self.reserve(0x500)
        blocks = tuple(self.reserve(0xD0) for _ in outgoing)
        labels = tuple(self.reserve(0x20) for _ in blocks)
        owned = self.reserve(max(8, len(order) * 8))
        self.put(function + 0x3E0, "QII", owned, len(order), len(order))
        self.put(owned, f"{len(order)}Q", *(blocks[i] for i in order))
        for block, label, successors, predecessors in zip(blocks, labels, outgoing, incoming, strict=True):
            self.put(block + 0x68, "2Q", function, label)
            for offset, edges in ((0x18, predecessors), (0x28, successors)):
                vector = self.reserve(max(8, len(edges) * 8))
                self.put(block + offset, "QII", vector, len(edges), len(edges))
                self.put(vector, f"{len(edges)}Q", *(blocks[i] for i in edges))
        if additional_entries:
            capacity = 16
            map_data = self.reserve(capacity * 16)
            self.put(function + 0xE0, "Q3I", map_data, len(additional_entries), 0, capacity)
            self.put(map_data, f"{capacity * 2}Q", *((MASK64 - 0xFFF, 0) * capacity))
            for block in additional_entries:
                label = labels[block]
                index = ((label ^ (label >> 5)) >> 4) & (capacity - 1)
                for step in range(1, capacity):
                    if self.get(map_data + 16 * index, "Q")[0] == MASK64 - 0xFFF:
                        break
                    index = (index + step) & (capacity - 1)
                self.put(map_data + 16 * index, "2Q", label, label)
        return function, blocks

    def replay(self, outgoing, incoming, order, additional_entries, supplied):
        self.heap_cursor, self.allocations = self.heap_base, {}
        function, blocks = self.prepare_graph(outgoing, incoming, order, additional_entries)
        state, output = self.reserve(0x30), self.reserve(24)
        old = self.reserve(24) if supplied else 0
        old_inner = 0
        if supplied:
            self.put(output, "3Q", old, old + 24, old + 24)
            if blocks:
                old_inner = self.reserve(8)
                self.put(old_inner, "Q", blocks[-1])
                self.put(old, "3Q", old_inner, old_inner + 8, old_inner + 8)
        before = self.allocations.copy()
        self.call(COLLECT_ABSTRACT, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, output), (UC_X86_REG_R8, function)),
                  count=200_000)
        actual = read_groups(self, output, blocks)
        self.call(DESTROY_GROUPS, ((UC_X86_REG_RCX, output),), count=20_000)
        if supplied:
            del before[old]
        if old_inner:
            del before[old_inner]
        assert before == self.allocations and self.get(output, "3Q") == (0, 0, 0)
        return actual


def graphs():
    for mask in range(1 << 9):
        yield tuple(tuple(target for target in range(3) if mask & (1 << (3 * block + target)))
                    for block in range(3))
    yield ()
    yield ((0,),)
    yield ((), (0,))
    yield ((1, 3), (2,), (1, 4), (4, 4), ())
    yield ((1,), (4, 2), (1,), (2,), (), (5,))
    yield tuple((i + 1,) for i in range(16)) + ((),)


def compare(probe):
    totals, witnesses = Counter(), []
    for outgoing in graphs():
        plain = tuple(range(len(outgoing)))
        for order, reversed_edges, extra, supplied in product(
            tuple(dict.fromkeys((plain, plain[::-1]))), (False, True), (False, True), (False, True),
        ):
            successors = tuple(row[::-1] for row in outgoing) if reversed_edges else outgoing
            incoming = tuple(tuple(source for source in plain for target in successors[source] if target == block)
                             for block in plain)
            if reversed_edges:
                incoming = tuple(row[::-1] for row in incoming)
            alternate = (order[-1],) if extra and len(order) > 1 else ()
            groups = collect_abstract_groups(successors, incoming, order, alternate)
            first_group = (len(order) - 1,) if order else ()
            prefix = (first_group,) if supplied else ()
            actual = probe.replay(successors, incoming, order, alternate, supplied)
            assert actual == (*prefix, *groups), (outgoing, order, incoming, alternate, supplied, actual, groups)
            covered = sum(map(len, groups))
            totals.update(cases=1, groups=len(groups), members=covered, ungrouped=len(order) - covered,
                          extra_entries=bool(alternate), appended_to_existing=supplied,
                          multi_block_groups=sum(len(group) > 1 for group in groups))
            if outgoing in (((), (0,)), ((1,), (4, 2), (1,), (2,), (), (5,))) and not reversed_edges and not supplied:
                witnesses.append(dict(successors=successors, owned_order=order, extra_entry=alternate, groups=groups))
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerAbstractProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
