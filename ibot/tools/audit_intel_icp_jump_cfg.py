"""Compare Intel's jump-table guard and fallback profile repair with the model."""

import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.promotion import (
    JumpTablePromotionLayout, ProfiledEdge, TargetProfile, fix_jump_table_promotion_layout,
)
from .audit_intel_icp_call_cfg import (
    DATA, FUNCTION, RETURN, TARGETS, CallCfgProbe, block,
)
from .audit_intel_inline_heap import IntelHeap, compare_pop_order
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import map_ranges


LOOKUP_EDGE = (0x2C4300, 0x2C433D)
APPEND_SYMBOL = 0x280930
FREE_SYMBOLS = 0x3BA304
SYMBOL_MAP = DATA + 0x6400
SYMBOL_VECTOR = DATA + 0x7400
SUCCESSOR_SET = DATA + 0x8000
SET_CODE = {
    "insert_successor_membership": (0x451340, 0x4513DC),
    "probe_successor_bucket": (0x4513E0, 0x45145D),
    "grow_successor_membership": (0x451520, 0x45164E),
}
RANGES = {
    "jump_table_repair": (0x359572, 0x3597CB),
    "find_fallback_profile": LOOKUP_EDGE,
}


def observe_sites(path, image):
    indexed, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x359575, "je", "0x3597cb"),
        (0x359595, "call", "0x2c48f0"),
        (0x3595E8, "mov", "rax, qword ptr [r14 + 0x10]"),
        (0x3595FD, "lea", "r8, [r14 + 0x10]"),
        (0x35965F, "mov", "qword ptr [r14 + 0x98], r12"),
        (0x3596F4, "call", "0x2c4710"),
        (0x359707, "sub", "r12, qword ptr [rdi + rax]"),
        (0x359716, "call", "0x2c4710"),
        (0x359722, "call", "0x2c4300"),
        (0x35973C, "cmovbe", "rcx, rbx"),
        (0x359740, "mov", "qword ptr [r9], rcx"),
        (0x35975B, "cmovbe", "rax, rbx"),
        (0x359762, "mov", "qword ptr [r9 + 8], rax"),
        (0x2C432A, "cmp", "qword ptr [rax], rdx"),
        (0x2C432D, "je", "0x2c4339"),
    ):
        instruction = indexed[address]
        assert (instruction.mnemonic, instruction.op_str) == (mnemonic, operands), (hex(address), instruction)
    return ranges


class JumpCfgProbe(CallCfgProbe):
    def __init__(self, image):
        super().__init__(image)
        start, end = LOOKUP_EDGE
        self.machine.mem_write(start, read_rva(image, start, end - start))
        map_ranges(self.machine, image, SET_CODE.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.install_stub(0x172CE00, self.fill_membership)
        for address, handler in ((APPEND_SYMBOL, self.append_symbol), (FREE_SYMBOLS, self.free_symbols),
                                 (0x170A900, self.allocate_membership)):
            page = address & ~0xFFF
            self.machine.mem_map(page, 0x1000)
            self.install_stub(address, handler)
            self.machine.mem_protect(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.membership_size = 0

    def allocate_membership(self, uc, address, size, data):
        length = uc.reg_read(UC_X86_REG_RCX)
        assert not self.membership_size and 0 < length <= 0x1000
        self.membership_size = length
        self.membership_growths += 1
        uc.reg_write(UC_X86_REG_RAX, SUCCESSOR_SET)

    def fill_membership(self, uc, address, size, data):
        destination, byte, length = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert destination == SUCCESSOR_SET and length == self.membership_size
        uc.mem_write(destination, bytes((byte & 0xFF,)) * length)
        uc.reg_write(UC_X86_REG_RAX, destination)

    def release(self, uc, address, size, data):
        if uc.reg_read(UC_X86_REG_RCX) == SUCCESSOR_SET:
            assert self.membership_size
            self.membership_size = 0
        else:
            super().release(uc, address, size, data)

    def append_symbol(self, uc, address, size, data):
        header = uc.reg_read(UC_X86_REG_RCX)
        assert self.get(header, "QQQ") == (0, 0, 0)
        symbol, = self.get(uc.reg_read(UC_X86_REG_R8), "Q")
        self.put(SYMBOL_VECTOR, "Q", symbol)
        self.put(header, "QQQ", SYMBOL_VECTOR, SYMBOL_VECTOR + 8, SYMBOL_VECTOR + 0x100)

    def free_symbols(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == SYMBOL_VECTOR

    def jump_layout(self, block_count, targets, target_blocks, generated, previous, by_target):
        self.seed(block_count, targets, generated, True, by_target)
        self.membership_growths = 0
        self.machine.reg_write(UC_X86_REG_R8, 0)
        self.machine.reg_write(UC_X86_REG_R9, 1)

        # Seed the function's symbol-to-block map with the destination labels.
        capacity = 16
        self.put(FUNCTION + 0x2A8, "Q", SYMBOL_MAP)
        self.put(FUNCTION + 0x2B8, "I", capacity)
        self.put(SYMBOL_MAP, f"{2 * capacity}Q", *((0xFFFFFFFFFFFFF000, 0) * capacity))
        for index in dict.fromkeys(target_blocks):
            symbol = 0x120000 + 0x10 * index
            bucket = ((symbol ^ (symbol >> 5)) >> 4) & (capacity - 1)
            self.put(SYMBOL_MAP + bucket * 16, "QQ", symbol, block(index))
        for i, index in enumerate(target_blocks):
            self.put(TARGETS + i * 0x48 + 0x10, "Q", 0x120000 + 0x10 * index)

        for index in {edge.target for edge in previous}:
            self.seed_block(index, UNKNOWN_COUNT)
            preds = [block(0) for edge in previous if edge.target == index]
            self.put(block(index) + 0x100, f"{len(preds)}Q", *preds)
            self.put(block(index) + 0x20, "I", len(preds))
        for i, edge in enumerate(previous):
            self.put(block(0) + 0x180 + i * 8, "Q", block(edge.target))
            self.put(block(0) + 0x200 + i * 16, "QQ", edge.count, edge.misses)
        self.put(block(0) + 0x30, "I", len(previous))
        self.put(block(0) + 0x40, "I", len(previous))

        self.run(RETURN)
        assert not self.machine.reg_read(UC_X86_REG_RAX) and not self.membership_size
        fallback = self.output_order[-1]
        moved = tuple(ProfiledEdge(fallback, e.target, e.count, e.misses) for e in previous)
        assert tuple(self.additions[:len(previous)]) == moved
        guard_edges = tuple(edge for guard in (0, *self.output_order[:-1]) for edge in self.peek_edges(block(guard)))
        assert guard_edges == tuple(self.additions[len(previous):])
        return JumpTablePromotionLayout(
            self.get(block(0) + 0x98, "Q")[0], self.output_order,
            tuple(self.get(block(i) + 0x98, "Q")[0] for i in self.output_order),
            guard_edges, self.peek_edges(block(fallback)),
        )


def compare(image):
    probe = JumpCfgProbe(image)
    original_heap = IntelHeap(image)
    cases = (
        ((TargetProfile(60, 20), TargetProfile(40, 9)), (10, 11),
         (ProfiledEdge(0, 10, 100, 25), ProfiledEdge(0, 11, 5, 15))),
        ((TargetProfile(10, 5, 3), TargetProfile(21, 2, 2)), (10, 11),
         (ProfiledEdge(0, 10, 11, 7), ProfiledEdge(0, 11, 23, 0))),
        ((TargetProfile(0, 7, 2), TargetProfile(0, 0, 1)), (10, 10),
         (ProfiledEdge(0, 10, UNKNOWN_COUNT, 1), ProfiledEdge(0, 10, 10, 2))),
    )
    counts = dict(by_target=0, by_index=0, heap_handoffs=0)
    example = None
    for block_count in (UNKNOWN_COUNT, 0, 1, 31, 80, 101, 1 << 63):
        for targets, destinations, previous in cases:
            for by_target in (True, False):
                entries = len(targets) if by_target else sum(max(1, profile.indices) for profile in targets)
                for chosen in range(1, entries + 1):
                    generated = tuple(range(1, chosen + 1))
                    actual = probe.jump_layout(block_count, targets, destinations, generated, previous, by_target)
                    expected = fix_jump_table_promotion_layout(
                        0, block_count, targets, destinations, generated, previous, by_target=by_target,
                    )
                    assert actual == expected, (block_count, chosen, by_target, actual, expected)
                    counts["by_target" if by_target else "by_index"] += 1
                    profile = dict(zip(actual.inserted_blocks, actual.block_counts))
                    profile[0] = actual.source_count
                    pop_order = compare_pop_order(original_heap, (0, *actual.inserted_blocks), profile)
                    counts["heap_handoffs"] += 1
                    if block_count == 80 and not by_target and targets is cases[1][0] and chosen == 3:
                        example = {**asdict(actual), "heap_pop_order": pop_order}
    return counts, example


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
    ranges = observe_sites(args.dll, image)
    counts, example = compare(image)
    result = dict(
        sha256=digest, ranges=ranges, comparisons=counts, repeated_index_example=example,
        additional_stubs=dict(append_symbol=APPEND_SYMBOL, free_symbols=FREE_SYMBOLS),
    )
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
