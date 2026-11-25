"""Verify Intel's indirect-call CFG and profile repair on synthetic blocks."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RBP,
    UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.inline_heap import InlineBlockHeap
from ibot.reference.promotion import (
    CallPromotionLayout, ProfiledEdge, TargetProfile, TargetWeights,
    fix_call_promotion_layout, scale_target_profiles,
)
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_inline_heap import IntelHeap


FIX_CFG = 0x359390
AFTER_SCALING = 0x359572
ADD_SUCCESSOR = 0x2C4710
MOVE_SUCCESSORS = 0x2C48F0
CLEAR_SUCCESSORS = 0x2C4A40
GROW_VECTOR = 0x2813C0
INSERT_BLOCKS = 0x29DB40
FREE_VECTOR = 0x1708BA0
MOVE_MEMORY = 0x172C760
RANGES = {
    "direct_and_index_builders": (0x35C29D, 0x35C35B),
    "rewrite_and_repair_calls": (0x35C6D7, 0x35C745),
    "initialize_generated_count": (0x359004, 0x35900F),
    "fix_cfg": (FIX_CFG, 0x359B3F),
    "append_successor": (ADD_SUCCESSOR, 0x2C47F3),
    "move_successors": (MOVE_SUCCESSORS, 0x2C4980),
    "clear_successors": (CLEAR_SUCCESSORS, 0x2C4C30),
    "update_layout": (0x29DC59, 0x29DCB9),
}


def observe_sites(path, image):
    indexed, evidence = observe_instruction_ranges(path, image, RANGES)

    def expect(address, mnemonic, operands):
        inst = indexed[address]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(address), inst)

    expect(0x35C2D3, "mov", "r10, qword ptr [rax + 0x9b0]")
    expect(0x35C317, "mov", "r10, qword ptr [rax + 0x9a8]")
    expect(0x35C70A, "call", "0x358620")
    expect(0x35C740, "call", "0x359390")
    expect(0x359004, "mov", "qword ptr [r14 + 0x98], 0xffffffffffffffff")
    expect(0x3593D6, "mov", "rax, qword ptr [rdx + 0x98]")
    expect(0x359400, "add", "r13, qword ptr [rax + 0x28]")
    expect(0x359444, "mov", "r13d, 1")
    expect(0x35948C, "imul", "r15, r13")
    expect(0x3594A3, "div", "rdi")
    expect(0x3594B6, "div", "rdi")
    expect(0x3594F2, "imul", "rax, qword ptr [rsi + 0x28]")
    expect(0x3594FA, "div", "r15")
    expect(0x35950A, "imul", "rax, qword ptr [rsi + 0x20]")
    expect(0x35950F, "div", "r15")
    expect(0x3597ED, "call", "0x2c48f0")
    expect(0x2C4957, "mov", "rax, qword ptr [rsi + 0x98]")
    expect(0x2C496D, "mov", "qword ptr [rbp + 0x98], rax")
    expect(0x2C4BF5, "mov", "dword ptr [r13 + 0x30], 0")
    expect(0x2C4BFD, "mov", "dword ptr [r13 + 0x40], 0")
    expect(0x2C47A1, "movups", "xmmword ptr [rax + rcx*8], xmm0")
    expect(0x35980E, "call", "0x2c4710")
    expect(0x359828, "call", "0x2c4710")
    expect(0x3598EA, "mov", "qword ptr [rcx + 0x98], r14")
    expect(0x359963, "add", "r14, 8")
    expect(0x359AED, "mov", "qword ptr [rdx + 0x98], r12")
    expect(0x359AF8, "call", "0x29db40")
    expect(0x29DC78, "lea", "eax, [rdx + 1]")
    expect(0x29DCA1, "lea", "rcx, [rsi + 0x400]")
    expect(0x29DCA8, "call", "0x2c2f20")
    return evidence


DATA = 0x1000000
TARGETS = DATA + 0x100
TARGET_VECTOR = DATA + 0x500
GENERATED = DATA + 0x540
POINTERS = DATA + 0x600
BLOCKS = DATA + 0x1000
FUNCTION = DATA + 0x6000
VECTOR_STORAGE = DATA + 0x7000
STACK = DATA + 0x9808
RETURN = 0x359FF0
BLOCK_STRIDE = 0x400
EXISTING_TARGET = 10


def block(label):
    return BLOCKS + label * BLOCK_STRIDE


def label(pointer):
    assert pointer >= BLOCKS and (pointer - BLOCKS) % BLOCK_STRIDE == 0, hex(pointer)
    return (pointer - BLOCKS) // BLOCK_STRIDE


class CallCfgProbe:
    """Run original profile repair, successor append, and successor transfer."""

    def __init__(self, image):
        self.machine = Uc(UC_ARCH_X86, UC_MODE_64)
        self.machine.mem_map(DATA, 0xA000, UC_PROT_READ | UC_PROT_WRITE)
        for page, roles, stubs in (
            (0x359000, ("fix_cfg",), {}),
            (0x2C4000, ("append_successor", "move_successors", "clear_successors"), {}),
            (0x281000, (), {GROW_VECTOR: self.grow}),
            (0x29D000, (), {INSERT_BLOCKS: self.record_insertion}),
            (0x1708000, (), {FREE_VECTOR: self.release}),
            (0x172C000, (), {MOVE_MEMORY: self.move_memory}),
        ):
            self.machine.mem_map(page, 0x1000)
            for role in roles:
                start, stop = RANGES[role]
                self.machine.mem_write(start, read_rva(image, start, stop - start))
            for address, handler in stubs.items():
                self.machine.mem_write(address, b"\xc3")
                self.machine.hook_add(UC_HOOK_CODE, handler, begin=address, end=address)
            self.machine.mem_protect(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.hook_add(UC_HOOK_CODE, self.record_edge, begin=ADD_SUCCESSOR, end=ADD_SUCCESSOR)
        self.machine.hook_add(UC_HOOK_CODE, self.stop_after_scaling, begin=AFTER_SCALING, end=AFTER_SCALING)
        self.stop = RETURN
        self.output_order = ()
        self.additions = []
        self.allocated = []

    def put(self, address, fmt, *values):
        self.machine.mem_write(address, struct.pack("<" + fmt, *values))

    def get(self, address, fmt):
        fmt = "<" + fmt
        return struct.unpack(fmt, self.machine.mem_read(address, struct.calcsize(fmt)))

    def grow(self, uc, address, size, data):
        header = uc.reg_read(UC_X86_REG_RCX)
        width = uc.reg_read(UC_X86_REG_R9)
        requested = uc.reg_read(UC_X86_REG_R8)
        old, length, _ = self.get(header, "QII")
        assert width == 16 and requested <= 32 and len(self.allocated) < 2
        destination = VECTOR_STORAGE + len(self.allocated) * 0x200
        if length:
            uc.mem_write(destination, bytes(uc.mem_read(old, length * width)))
        self.put(header, "QII", destination, length, 32)
        self.allocated.append(destination)

    def release(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) in self.allocated

    def peek_edges(self, address):
        successors, count = self.get(address + 0x28, "QI")
        weights, weight_count = self.get(address + 0x38, "QI")
        assert count == weight_count
        return tuple(
            ProfiledEdge(label(address), label(self.get(successors + index * 8, "Q")[0]),
                         *self.get(weights + index * 16, "QQ"))
            for index in range(count)
        )

    def move_memory(self, uc, address, size, data):
        destination = uc.reg_read(UC_X86_REG_RCX)
        source = uc.reg_read(UC_X86_REG_RDX)
        length = uc.reg_read(UC_X86_REG_R8)
        assert length <= 0x80
        uc.mem_write(destination, bytes(uc.mem_read(source, length)))
        uc.reg_write(UC_X86_REG_RAX, destination)

    def record_edge(self, uc, address, size, data):
        self.additions.append(ProfiledEdge(
            label(uc.reg_read(UC_X86_REG_RCX)), label(uc.reg_read(UC_X86_REG_RDX)),
            uc.reg_read(UC_X86_REG_R8), uc.reg_read(UC_X86_REG_R9),
        ))

    def record_insertion(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == FUNCTION
        assert uc.reg_read(UC_X86_REG_RDX) == block(0)
        assert uc.reg_read(UC_X86_REG_R9) & 0xFF == 1
        start, end = self.get(uc.reg_read(UC_X86_REG_R8), "QQ")
        self.output_order = tuple(label(pointer) for pointer in self.get(start, f"{(end - start)//8}Q"))

    def seed(self, block_count, targets, generated, tail, by_target):
        self.output_order = ()
        self.additions.clear()
        self.allocated.clear()
        for i, profile in enumerate(targets):
            self.put(TARGETS + i * 0x48 + 0x20, "QQQQ", profile.misses, profile.count, 0, profile.indices * 8)
        self.put(TARGET_VECTOR, "QQ", TARGETS, TARGETS + len(targets) * 0x48)
        self.put(POINTERS, f"{len(generated)}Q", *(block(index) for index in generated))
        self.put(GENERATED, "QQQ", POINTERS, POINTERS + len(generated) * 8, POINTERS + 0x80)
        for index in (0, *generated, EXISTING_TARGET):
            address = block(index)
            self.put(address + 0x18, "QIIQIIQII", address + 0x100, 0, 16,
                     address + 0x180, 0, 16, address + 0x200, 0, 16)
            self.put(address + 0x68, "Q", FUNCTION)
            self.put(address + 0x98, "Q", block_count if index == 0 else UNKNOWN_COUNT)
        if not tail:
            self.put(block(0) + 0x180, "Q", block(EXISTING_TARGET))
            self.put(block(0) + 0x200, "QQ", 17, 4)
            self.put(block(0) + 0x30, "I", 1)
            self.put(block(0) + 0x40, "I", 1)
            self.put(block(EXISTING_TARGET) + 0x100, "Q", block(0))
            self.put(block(EXISTING_TARGET) + 0x20, "I", 1)
        self.put(STACK, "QQQQQQQB", RETURN, 0, 0, 0, 0, GENERATED, TARGET_VECTOR, int(by_target))
        for register, value in (
            (UC_X86_REG_RSP, STACK), (UC_X86_REG_RDX, block(0)),
            (UC_X86_REG_R8, int(tail)), (UC_X86_REG_R9, 0),
        ):
            self.machine.reg_write(register, value)

    def run(self, stop):
        self.stop = stop
        self.machine.emu_start(FIX_CFG, RETURN, count=16000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == stop

    def stop_after_scaling(self, uc, address, size, data):
        if self.stop == address:
            uc.emu_stop()

    def profiles(self, block_count, targets, by_target):
        self.seed(block_count, targets, (), True, by_target)
        self.run(AFTER_SCALING)
        frame = self.machine.reg_read(UC_X86_REG_RBP)
        raw, raw_count = self.get(frame - 0x61, "QI")
        scaled, scaled_count = self.get(frame - 0x71, "QI")
        assert raw_count == scaled_count
        return tuple(
            TargetWeights(*self.get(raw + i * 16, "QQ"), *self.get(scaled + i * 16, "QQ"))
            for i in range(raw_count)
        )

    def layout(self, block_count, targets, generated, tail):
        self.seed(block_count, targets, generated, tail, True)
        self.run(RETURN)
        continuation = self.machine.reg_read(UC_X86_REG_RAX)
        assert self.get(block(0) + 0x98, "Q")[0] == block_count
        if continuation:
            preds, size = self.get(block(EXISTING_TARGET) + 0x18, "QI")
            assert size == 1 and self.get(preds, "Q") == (continuation,)
        counts = tuple(self.get(block(i) + 0x98, "Q")[0] for i in self.output_order)
        stored_edges = tuple(edge for i in (0, *self.output_order) for edge in self.peek_edges(block(i)))
        assert sorted(stored_edges, key=edge_key) == sorted(self.additions, key=edge_key)
        return CallPromotionLayout(self.output_order, counts, tuple(self.additions),
                                   label(continuation) if continuation else None)


def edge_key(edge):
    return edge.source, edge.target, edge.count, edge.misses


def compare(image):
    probe = CallCfgProbe(image)
    original_heap = IntelHeap(image)
    block_counts = (UNKNOWN_COUNT, 0, 1, 31, 101, 1 << 63)
    distributions = (
        (TargetProfile(60, 20), TargetProfile(30, 10), TargetProfile(10, 2)),
        (TargetProfile(10, 5, 3), TargetProfile(21, 2, 2)),
        (TargetProfile(0, 0), TargetProfile(0, 0)),
    )
    counts = dict(profile_vectors=0, ordinary_calls=0, tail_calls=0, heap_handoffs=0)
    example = None
    for block_count in block_counts:
        for targets in distributions:
            for by_target in (False, True):
                actual = probe.profiles(block_count, targets, by_target)
                assert actual == scale_target_profiles(block_count, targets, by_target=by_target)
                counts["profile_vectors"] += 1
            for chosen in range(1, len(targets) + 1):
                for tail in (False, True):
                    generated = tuple(range(1, 2 * chosen + 1 + int(not tail)))
                    actual = probe.layout(block_count, targets, generated, tail)
                    expected = fix_call_promotion_layout(0, block_count, targets, generated, tail=tail)
                    assert actual.inserted_blocks == expected.inserted_blocks
                    assert actual.block_counts == expected.block_counts
                    assert actual.continuation == expected.continuation
                    additions = actual.added_edges
                    if not tail:
                        assert additions[0] == ProfiledEdge(expected.continuation, EXISTING_TARGET, 17, 4)
                        additions = additions[1:]
                    assert additions == expected.added_edges, (block_count, targets, generated, tail)
                    counts["tail_calls" if tail else "ordinary_calls"] += 1
                    actual_counts = dict(zip(actual.inserted_blocks, actual.block_counts))
                    expected_counts = dict(zip(expected.inserted_blocks, expected.block_counts))
                    actual_counts[0] = expected_counts[0] = block_count
                    original_heap.seed((0, *actual.inserted_blocks), actual_counts)
                    heap = InlineBlockHeap((0, *expected.inserted_blocks), expected_counts)
                    pop_order = []
                    while heap:
                        assert heap.slots == original_heap.slots()
                        original_pop = original_heap.pop()
                        assert heap.pop() == original_pop
                        pop_order.append(original_pop)
                    counts["heap_handoffs"] += 1
                    if block_count == 101 and targets is distributions[0] and chosen == 2 and not tail:
                        example = dict(inserted=actual.inserted_blocks, block_counts=actual.block_counts,
                                       continuation=actual.continuation, heap_pop_order=pop_order)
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
    evidence = observe_sites(args.dll, image)
    comparisons, example = compare(image)
    result = dict(
        sha256=digest, ranges=evidence, comparisons=comparisons, ordinary_example=example,
        stubbed_calls=dict(grow_vector=GROW_VECTOR, insert_blocks=INSERT_BLOCKS,
                           free_vector=FREE_VECTOR, memmove=MOVE_MEMORY),
    )
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
