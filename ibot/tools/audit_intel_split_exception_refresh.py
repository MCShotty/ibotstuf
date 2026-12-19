"""Replay Intel's exception refresh after adding blocks to a function."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX

from ibot.reference.function_splitting import propagate_split_block_states, refresh_split_exception_links
from .audit_intel_ext_tsp_layout import SUPPORT as POINTER_SEARCH
from .audit_intel_icp_index_vector import IndexVectorProbe
from .audit_intel_icp_jump_registry import RANGES as TREE_RANGES
from .audit_intel_icp_summary_scheduler import RANGES as TREE_RELEASE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_function_order import ISA_FEATURES
from .audit_intel_x86_shortening import map_ranges


REFRESH = 0x298F60
RANGES = {
    "assign_owned_ordinals_and_refresh_exception_metadata": (REFRESH, 0x298FB2),
    "propagate_block_states": (0x29A420, 0x29A608),
    "propagate_thrower_links": (0x29A610, 0x29A994),
    "find_initialized_predecessor_state": (0x2AAEE0, 0x2AAFE4),
    "find_initialized_predecessor_throwers": (0x2AB100, 0x2AB2FF),
    "insert_visited_block": (0x2AAFF0, 0x2AB0F0),
    "insert_visited_tree_node": TREE_RANGES["insert_tree_node"],
    "release_visited_tree_nodes": TREE_RELEASE["destroy_pending_tree"],
    "find_pointer_in_exception_vector": POINTER_SEARCH["find_pointer"],
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x298F7B, "mov", "dword ptr [rdx + 0xa0], r8d"), (0x298F8E, "movsx", "ecx, byte ptr [rcx + 0x2a]"),
        (0x298FA4, "jmp", "0x29a420"), (0x298FAC, "jmp", "0x29a610"),
        (0x29A434, "cmp", "dword ptr [rbp + 0xb4], -1"), (0x29A545, "call", "0x2aaee0"),
        (0x29A551, "cmovge", "rdi, rbx"), (0x29A62A, "cmp", "byte ptr [rax + 0xb8], 0"),
        (0x29A676, "cmp", "byte ptr [rax + 0xc1], 0"), (0x29A808, "call", "0x2ab100"),
        (0x29A814, "cmovne", "rdi, rbx"), (0x29A890, "mov", "qword ptr [rax + rcx*8], rbp"),
        (0x29A8E1, "mov", "qword ptr [rax + rcx*8], r15"), (0x29A8F5, "mov", "byte ptr [rbp + 0xb8], 1"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, synthetic_inputs=["owned blocks, normal predecessors and exception links",
                                                 "block state fields and function selector", "runtime allocation and copy"])


class ExceptionRefreshProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((ISA_FEATURES, ISA_FEATURES + 4),), UC_PROT_READ, reuse_pages=True)
        self.put(ISA_FEATURES, "I", 0)

    def write_vector(self, at, pointers):
        count = len(pointers)
        storage = self.reserve(8 * count) if count else at + 16
        if pointers:
            self.put(storage, f"{count}Q", *pointers)
        self.put(at, "Q2I", storage, count, count)

    def read_vector(self, at, indices):
        storage, count = self.get(at, "QI")
        return tuple(indices[block] for block in self.get(storage, f"{count}Q"))

    def refresh(self, order, predecessors, pads, throwers, valid, initialized, states, selector):
        self.heap_cursor, self.allocations = self.heap_base, {}
        function = self.reserve(0x500)
        blocks = tuple(self.reserve(0x100) for _ in order)
        self.put(function + 0x2A, "B", selector)
        self.write_vector(function + 0x3E0, tuple(blocks[index] for index in order))
        for index, block in enumerate(blocks):
            for offset, rows in ((0x18, predecessors), (0x48, pads), (0x58, throwers)):
                self.write_vector(block + offset, tuple(blocks[target] for target in rows[index]))
            self.put(block + 0xA0, "2I", 0xFFFFFFFF, 0x40000000 + index)
            self.put(block + 0xB4, "iB", states[index], initialized[index])
            self.put(block + 0xC1, "B", valid[index])
        self.call(REFRESH, ((UC_X86_REG_RCX, function),), count=250_000)
        assert tuple(self.get(blocks[i] + 0xA0, "I")[0] for i in order) == tuple(range(len(order)))
        assert tuple(self.get(block + 0xA4, "I")[0] for block in blocks) == tuple(0x40000000 + i for i in range(len(order)))
        indices = {block: i for i, block in enumerate(blocks)}
        final = tuple(self.get(block + 0xB4, "iB") for block in blocks)
        final_states, final_ready = zip(*final, strict=True)
        final_pads = tuple(self.read_vector(block + 0x48, indices) for block in blocks)
        final_throwers = tuple(self.read_vector(block + 0x58, indices) for block in blocks)
        return final_states, final_ready, final_pads, final_throwers


def compare(image):
    probe = ExceptionRefreshProbe(image)
    base_predecessors = ((), (), (0, 1), (4, 2), (0,), (6,), (5, 2), (7,), (2, 1), ())
    pads = ((), (), (7, 1), (), (), (), (), (), (0, 7, 1), (1, 0))
    throwers = tuple(tuple(source for source, targets in enumerate(pads) if block in targets) for block in range(len(pads)))
    totals = Counter(cases=0, updated_states=0, refreshed_blocks=0, removed_landing_pad_links=0, inserted_thrower_links=0,
                     skipped_initialization=0, multihop_state_updates=0, last_predecessor_choices=0)
    digest = hashlib.sha256()
    for selector, reverse_predecessors, reverse_ownership, initialized_entry, (first_state, other_state), valid_pad in product(
        (0, 1, 2, 3, 4, 0xFF), (False, True), (False, True), (False, True), ((17, -1), (-2, 28), (-1, 37)), (False, True),
    ):
        length = len(base_predecessors)
        order = (0, *range(length - 1, 0, -1)) if reverse_ownership else tuple(range(length))
        predecessors = tuple(row[::-1] for row in base_predecessors) if reverse_predecessors else base_predecessors
        valid = tuple(i != 7 or valid_pad for i in range(length))
        ready = (initialized_entry, True, False, False, False, False, False, True, False, False)
        states = (first_state, other_state, -2, -3, -4, -2, -8, -13, -1, -20)
        expected_states = propagate_split_block_states(order, predecessors, states) if selector in (2, 3) else states
        expected_links = refresh_split_exception_links(order, predecessors, valid, ready, pads, throwers) if selector == 1 else (ready, pads, throwers)
        actual = probe.refresh(order, predecessors, pads, throwers, valid, ready, states, selector)
        assert actual == (expected_states, *expected_links), (selector, order, states, actual, expected_states, expected_links)
        totals["cases"] += 1
        totals["updated_states"] += sum(before != after for before, after in zip(states, actual[0], strict=True))
        totals["refreshed_blocks"] += sum(end and not start for start, end in zip(ready, actual[1], strict=True))
        totals["removed_landing_pad_links"] += sum(len(set(before) - set(after)) for before, after in zip(pads, actual[2], strict=True))
        totals["inserted_thrower_links"] += sum(len(after) - len(before) for before, after in zip(throwers, actual[3], strict=True))
        totals["skipped_initialization"] += (selector == 1 and not initialized_entry) or (selector in (2, 3) and first_state < -1)
        totals["multihop_state_updates"] += actual[0][5] != states[5]
        totals["last_predecessor_choices"] += actual[0][2] != states[2]
        digest.update(json.dumps((selector, reverse_predecessors, reverse_ownership, initialized_entry, first_state,
                                  other_state, valid_pad, actual)).encode())
    return dict(**totals, result_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
