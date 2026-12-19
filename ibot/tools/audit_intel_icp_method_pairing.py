"""Replay Intel's conversion of memory-profile samples into paired method guards."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_R13,
)

from .audit_intel_icp_aggressive_index import BC, FRAME, INSTRUCTIONS, MRI, RAX, RDX, SP
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_icp_method_fetch import ADD64ri8, CALL64m, CALL64r, FETCH_VECTOR, MOV64rm, MethodFetchProbe, transfer
from .audit_intel_icp_pic_classification import MOV64ri, memory
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import MC_INFO, map_ranges


START, STOP = 0x3579AB, 0x3583BB
GET_POINTER, VERBOSITY = 0x2FFA40, 0x2218340
CONSTANT = 0x1753750
RANGES = {
    "collect_and_pair_method_targets": (START, 0x3585C6),
    "find_containing_data": (0x2FA1A0, 0x2FA2A1),
    "insert_mapping_node": (0x283AD0, 0x283D2B),
    "destroy_mapping_subtree": (0x2AEF20, 0x2AEF75),
}
FIXTURES = 0x1500000
PROFILE, SAMPLES, TARGET_VECTOR, TARGETS, RESULT, DATA_TREE, DATA_OBJECTS, SYMBOLS, ASSEMBLER = (
    FIXTURES + offset for offset in (0, 0x80, 0x300, 0x380, 0x500, 0x600, 0xA00, 0x1A00, 0x1B00)
)
NODE_SIZE = 0x30
METHOD_A, METHOD_B = 0x140011000, 0x140012000
VTABLE_A, VTABLE_B = 0x140022000, 0x140023000
CHILD = VTABLE_A + 0x20
METHOD_A_SYMBOL, METHOD_B_SYMBOL, VTABLE_A_SYMBOL, VTABLE_B_SYMBOL, CHILD_SYMBOL = (
    0x1600000 + 32 * i for i in range(5)
)
OBJECTS = (
    (METHOD_A, 0x80, METHOD_A_SYMBOL, 0), (METHOD_B, 0x80, METHOD_B_SYMBOL, 0),
    (VTABLE_A, 0x100, VTABLE_A_SYMBOL, 0), (CHILD, 8, CHILD_SYMBOL, VTABLE_A),
    (VTABLE_B, 0, VTABLE_B_SYMBOL, 0),
)


def put_address_tree(probe, header, entries, *, stride=NODE_SIZE):
    entries = tuple(sorted(entries))

    def node_address(index):
        return header + (index + 1) * stride

    def make_tree(first, last, parent):
        if first == last:
            return header
        middle = (first + last) // 2
        node = node_address(middle)
        left = make_tree(first, middle, node)
        right = make_tree(middle + 1, last, node)
        key, value = entries[middle]
        probe.put(node, "QQQH6xQQ", left, parent, right, 0, key, value)
        return node

    root = make_tree(0, len(entries), header)
    first = node_address(0) if entries else header
    last = node_address(len(entries) - 1) if entries else header
    probe.put(header, "QQQH", first, root, last, 0x101)
    return {key: node_address(i) + 0x28 for i, (key, _) in enumerate(entries)}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x357A0C], 1) == CONSTANT
    assert rip_target(instructions[0x357A34], 0) == VERBOSITY
    for site, mnemonic, operands in (
        (0x357A20, "add", "r12, qword ptr [rax + 0x30]"),
        (0x357A30, "sub", "rax, qword ptr [rbp - 0x18]"),
        (0x357B85, "call", "0x2ffa40"), (0x357CA8, "mov", "qword ptr [rcx + 0x28], r12"),
        (0x357E43, "add", "r15, 0x18"), (0x357EE3, "call", "0x2fa1a0"),
        (0x357EF5, "sub", "r12, qword ptr [rax + 0x30]"),
        (0x3580B1, "call", "0x577da0"), (0x3580B8, "jne", "0x3582c8"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    constant = hashlib.sha256(read_rva(image, CONSTANT, 16)).hexdigest()
    return dict(ranges=ranges, constant_sha256=constant, synthetic_image_pointer_reader=GET_POINTER)


class MethodPairingProbe(MethodFetchProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (
            (0x358000, RANGES["collect_and_pair_method_targets"][1]),
            RANGES["find_containing_data"], RANGES["insert_mapping_node"], RANGES["destroy_mapping_subtree"],
        ), UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_write(START, read_rva(image, START, 0x358000 - START))
        map_ranges(self.machine, image, ((CONSTANT, CONSTANT + 16),), UC_PROT_READ)
        self.machine.mem_map(FIXTURES, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(VERBOSITY & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(GET_POINTER & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_write(GET_POINTER, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.read_pointer, begin=GET_POINTER, end=GET_POINTER)
        self.put(BC + 0x2D8, "Q", DATA_TREE)
        self.put(BC + 0x3C0, "QQ", ASSEMBLER, MC_INFO)
        self.put(BC + 0x3F0, "Q", MRI)
        self.put(ASSEMBLER + 8, "I", 8)
        self.put(VERBOSITY, "I", 0)

    def read_pointer(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BC and uc.reg_read(UC_X86_REG_R9) == 8
        source = uc.reg_read(UC_X86_REG_R8)
        value = self.pointers.get(source)
        self.pointer_reads.append(source)
        output = uc.reg_read(UC_X86_REG_RDX)
        self.put(output, "Q8xB", 0 if value is None else value, int(value is None))
        uc.reg_write(UC_X86_REG_RAX, output)

    def prepare_data(self, objects):
        ordered = tuple(sorted(objects))
        addresses = {entry[0]: DATA_OBJECTS + 0x80 * i for i, entry in enumerate(ordered)}
        for i, (start, size, symbol, parent) in enumerate(ordered):
            body = addresses[start]
            name = SYMBOLS + 8 * i
            self.put(name, "Q", symbol)
            self.put(body + 8, "QQ", addresses.get(parent, 0), name)
            self.put(body + 0x30, "QQ", start, size)

        put_address_tree(self, DATA_TREE, addresses.items())
        return addresses

    def pair_methods(self, instructions, samples, pointers, targets, objects=OBJECTS):
        accepted, vtable, method, offset, fetched = self.classify_fetch(instructions, 0)
        assert accepted and fetched
        self.pointers = pointers
        self.pointer_reads = []
        objects_by_address = self.prepare_data(objects)
        for i, (obj, displacement, count) in enumerate(samples):
            self.put(SAMPLES + 24 * i, "QqQ", objects_by_address[obj] if obj else 0, displacement, count)
        self.put(PROFILE + 8, "QI", SAMPLES, len(samples))
        for i, symbol in enumerate(targets):
            self.put(TARGETS + 16 * i, "QQ", symbol, 0x10000000 + i)
        target_end = TARGETS + 16 * len(targets)
        self.put(TARGET_VECTOR, "QQQ", TARGETS, target_end, target_end)
        self.put(RESULT, "6Q", *([0xC0FFEE] * 6))
        self.put(FRAME + 0x110, "Q", TARGET_VECTOR)
        self.put(FRAME - 0x78, "Q", BC)
        self.put(FRAME - 0x68, "I", vtable)
        self.put(FRAME - 0x60, "Q", RESULT)
        self.put(FRAME - 0x58, "Q", PROFILE)
        self.put(FRAME - 0x30, "I", method)
        self.put(FRAME - 0x28, "Q", INSTRUCTIONS + 32 * (len(instructions) - 1))
        self.put(FRAME - 0x18, "q", offset)
        self.put(FRAME + 0x48, "Q", 0)
        self.put(SP + 0x40, "6Q", *self.get(FETCH_VECTOR, "QQQ"), 0, 0, 0)
        for reg, value in ((UC_X86_REG_RSP, SP), (UC_X86_REG_RBP, FRAME), (UC_X86_REG_R13, BC)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(START, STOP, count=40000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == STOP
        assert self.machine.reg_read(UC_X86_REG_RAX) == RESULT
        first, end, cap, fetch_first, fetch_end, fetch_cap = self.get(RESULT, "6Q")
        if fetch_first:
            assert first <= end == cap and (end - first) % 16 == 0
            assert fetch_first <= fetch_end == fetch_cap
            assert self.allocations.keys() == ({first, fetch_first} if first else {fetch_first})
            actual_fetch = tuple(self.get(i, "Q")[0] for i in range(fetch_first, fetch_end, 8))
            assert actual_fetch == tuple(INSTRUCTIONS + 32 * i for i in fetched)
        else:
            assert first == end == cap == fetch_end == fetch_cap == 0
            assert not self.allocations
            actual_fetch = ()
        return tuple(self.get(i, "Qq") for i in range(first, end, 16)), bool(actual_fetch)


def memory_call(offset):
    return ((CALL64m, memory(0, RAX, 1, 0, (IMMEDIATE, offset))[1:]),)


def compare(probe):
    counts = dict(ordered_pairs=0, zero_or_missing_samples=0, incomplete_pairs=0, register_liveness=0, zero_offset_add=0)
    for offset, reverse, wide_count in product((-32, 0, 64), (False, True), (False, True)):
        high, low = ((1 << 64) - 1, 0) if wide_count else (500, 1)
        first = (VTABLE_A, 0x10 + offset, high)
        second = (VTABLE_A, 0x34 + offset, low)
        samples = (second, first) if reverse else (first, second)
        samples += ((0, VTABLE_B + offset, 7),)
        pointers = {VTABLE_A + 0x10 + offset: METHOD_A, VTABLE_A + 0x34 + offset: METHOD_A, VTABLE_B + offset: METHOD_B}
        output = probe.pair_methods(memory_call(offset), samples, pointers,
                                    (METHOD_B_SYMBOL, METHOD_A_SYMBOL, METHOD_A_SYMBOL))
        chosen = (VTABLE_A_SYMBOL, 0x10 if reverse else 0x34)
        assert output == (((VTABLE_B_SYMBOL, 0), chosen, chosen), True)
        assert len(probe.pointer_reads) == 3
        counts["ordered_pairs"] += 1

    for base, expected in ((VTABLE_A + 0x12, (VTABLE_A_SYMBOL, 0x12)), (CHILD + 2, (CHILD_SYMBOL, 2)),
                           (CHILD + 8, (VTABLE_A_SYMBOL, 0x28))):
        samples = ((0, 0, 5000), (VTABLE_A, -VTABLE_A, 1), (0, 0x1234, 19), (0, 0x2345, 42), (0, base, 1))
        pointers = {0x2345: METHOD_A + 1, base: METHOD_A}
        assert probe.pair_methods(memory_call(0), samples, pointers, (METHOD_A_SYMBOL,)) == ((expected,), True)
        assert probe.pointer_reads == [0x1234, 0x2345, base]
        counts["zero_or_missing_samples"] += 1

    for invalid_base in (VTABLE_B + 1, VTABLE_A + 0x100, VTABLE_A - 0x200):
        for include_record in (False, True):
            samples = ((0, VTABLE_A, 5), (0, invalid_base, 5))
            pointers = {VTABLE_A: METHOD_A}
            if include_record:
                pointers[invalid_base] = METHOD_B
            output = probe.pair_methods(memory_call(0), samples, pointers, (METHOD_A_SYMBOL, METHOD_B_SYMBOL))
            assert output == ((), False)
            counts["incomplete_pairs"] += 1

    for same_register, redefine, offset in product((False, True), (False, True), (-24, 0, 24)):
        method = RAX if same_register else RDX
        load = (MOV64rm, memory(method, RAX, 1, 0, (IMMEDIATE, offset)))
        change_vtable = (MOV64ri, ((REGISTER, RAX), (IMMEDIATE, 0)))
        instructions = (load, change_vtable, transfer(CALL64r, method)) if redefine else (load, transfer(CALL64r, method))
        if same_register and redefine:
            continue  # The fetch classifier rejects this write to the method register.
        address = VTABLE_A + 0x10 + offset
        actual = probe.pair_methods(instructions, ((0, address, 1),), {address: METHOD_A}, (METHOD_A_SYMBOL,))
        expected = ((), False) if redefine else (((VTABLE_A_SYMBOL, 0x10),), True)
        assert actual == expected
        counts["register_liveness"] += 1
    for same_register, addend in product((False, True), (-128, 0, 127)):
        method = RAX if same_register else RDX
        add = (ADD64ri8, ((REGISTER, RAX), (REGISTER, RAX), (IMMEDIATE, addend)))
        load = (MOV64rm, memory(method, RAX, 1, 0, (IMMEDIATE, 0)))
        address = VTABLE_A + 0x10 + addend
        actual = probe.pair_methods((add, load, transfer(CALL64r, method)), ((0, address, 1),),
                                    {address: METHOD_A}, (METHOD_A_SYMBOL,))
        expected = (((VTABLE_A_SYMBOL, 0x10),), True) if same_register else ((), False)
        assert actual == expected
        counts["zero_offset_add"] += 1
    return counts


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(MethodPairingProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
