"""Verify the original conditional-region entry, arm order, and join selection."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP,
)

from ibot.reference.mispredict import RegionEntry, assess_region_entry
from .audit_intel_icp_index_vector import HEAP, IMMEDIATE, SYMBOL
from .audit_intel_mispredict_rewrite import FUNCTION, MispredictRewriteProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import VTABLE, map_ranges


ENTRY, ARM_SCAN, INSTRUCTION_CHECK, PATH_SCAN = 0x85C9B0, 0x85BEE0, 0x85B910, 0x85BFE0
CONDITION, CONDITIONAL_TEST, FREE_VECTOR = 0x39DE20, 0x1161DF0, 0x281290
COOKIE_RVA, EMPTY_KEY, CAPACITY = 0x215BEC0, 0xFFFFFFFFFFFFF000, 16
OWNER, POSTDOM, DOM_NODE, DOM_PARENT, SEEN, BLOCKS, NODES = (
    0x5280000 + offset for offset in (0, 0x100, 0x180, 0x1C0, 0x200, 0x400, 0x1000)
)
RANGES = {
    "select_conditional_region_entry": (ENTRY, 0x85D012),
    "scan_and_remember_block_suitability": (ARM_SCAN, 0x85BFDD),
    "instruction_suitability_boundary": (INSTRUCTION_CHECK, 0x85B915),
    "recursive_path_boundary": (PATH_SCAN, 0x85BFE5),
    "read_x86_condition": (CONDITION, 0x39DE88),
    "is_x86_jcc_opcode": (0x307F90, 0x307FA8),
    "is_two_way_conditional_block": (CONDITIONAL_TEST, 0x1161E43),
    "find_seen_block": (0x36B4D0, 0x36B54A),
    "look_up_region_node": (0x85A040, 0x85A157),
    "attach_parent_to_arm": (0x85D6B0, 0x85D78B),
    "push_arm_to_vector": (0x2F6C40, 0x2F6C86),
    "lookup_or_insert_block_check": (0x7CF080, 0x7CF161),
    "probe_bool_map_bucket": (0x2800A0, 0x280164),
    "lookup_region_members": (0x85B5A0, 0x85B689),
    "probe_region_members_map": (0x31FD20, 0x31FDE4),
}


def block(label):
    return BLOCKS + 0x100 * label


def node(label):
    return NODES + 0xC0 * label


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    assert struct.unpack("<Q", read_rva(image, VTABLE + 0x940, 8)) == (base + CONDITION,)
    for site, mnemonic, operands in (
        (0x85CA5D, "call", "0x1161df0"), (0x85CA8F, "mov", "rcx, qword ptr [rax + 0xb8]"),
        (0x85CB0C, "mov", "rax, qword ptr [rax + 8]"), (0x85CB10, "mov", "rax, qword ptr [rax]"),
        (0x85CB70, "call", "0x36b4d0"), (0x85CDF8, "mov", "rbx, qword ptr [rax + 8]"),
        (0x85CE07, "call", "0x85bee0"), (0x85CE55, "mov", "rbx, qword ptr [rax]"),
        (0x85CE63, "call", "0x85bee0"), (0x85CEE0, "call", "0x85bfe0"),
        (0x85CF21, "call", "0x85d6b0"), (0x85CF6D, "mov", "dword ptr [r15 + 0x14], eax"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, synthetic_inputs=["decoded block graph, postdominator map and region node records",
                                                "instruction suitability and recursive arm outcome callbacks",
                                                "initial cache, seen set and runtime allocation"])


class MispredictRegionProbe(MispredictRewriteProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC)
        map_ranges(self.machine, image, ((COOKIE_RVA, COOKIE_RVA + 8),), UC_PROT_READ)
        self.machine.mem_map(OWNER, 0x3000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(VTABLE + 0x940, "Q", CONDITION)
        self.put(FUNCTION + 0xB8, "Q", POSTDOM)
        self.put(OWNER + 0x60, "Q", FUNCTION)
        self.put(DOM_NODE + 8, "Q", DOM_PARENT)
        if not any(start <= FREE_VECTOR <= end for start, end, _ in self.machine.mem_regions()):
            self.machine.mem_map(FREE_VECTOR & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.callback_hooks = {}
        for site, handler in ((INSTRUCTION_CHECK, self.instruction_check), (PATH_SCAN, self.path_check),
                              (FREE_VECTOR, self.free_vector), (0x3BAB10, self.check_cookie)):
            self.machine.mem_write(site, b"\xc3")
            self.callback_hooks[site] = self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.note_arm, begin=ARM_SCAN, end=ARM_SCAN)

    def seed_map(self, address, rows, width):
        table = self.reserve(width * CAPACITY)
        self.put(address, "Q3I", table, len(rows), 0, CAPACITY)
        for i in range(CAPACITY):
            self.put(table + width * i, "Q", EMPTY_KEY)
        for key, value in rows:
            low = key & 0xFFFFFFFF
            index = ((low ^ (low >> 5)) >> 4) & (CAPACITY - 1)
            stride = 1
            while self.get(table + index * width, "Q") != (EMPTY_KEY,):
                index = (index + stride) & (CAPACITY - 1)
                stride += 1
            self.put(table + width * index, "Q", key)
            if width > 8:
                self.put(table + width * index + 8, "Q", value)

    def map_entries(self, header, width):
        table, count, tombstones, capacity = self.get(header, "Q3I")
        assert capacity == CAPACITY and tombstones == 0
        cells = range(table, table + capacity * width, width)
        occupied = {self.get(cell, "Q")[0]: cell for cell in cells if self.get(cell, "Q")[0] != EMPTY_KEY}
        assert count == len(occupied)
        return occupied

    def arguments(self):
        return tuple(self.machine.reg_read(register) for register in
                     (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9))

    def instruction_check(self, uc, address, size, data):
        owner, instruction, _, _ = self.arguments()
        assert owner == OWNER and instruction in self.instruction_ids
        child, index = self.instruction_ids[instruction]
        self.instruction_checks.append((child, index))
        uc.reg_write(UC_X86_REG_RAX, int(index != 1 or child not in self.unsuitable))

    def note_arm(self, uc, address, size, data):
        owner, child, _, _ = self.arguments()
        assert owner == OWNER and child in (block(1), block(2))
        self.block_checks.append((child - BLOCKS) // 0x100)

    def path_check(self, uc, address, size, data):
        owner, child, head_node, exit_block = self.arguments()
        head, _, seen = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x28, "3Q")
        assert (owner, head_node, exit_block, head, seen) == (OWNER, node(0), block(3), block(0), SEEN)
        label = (child - BLOCKS) // 0x100
        self.path_checks.append(label)
        uc.reg_write(UC_X86_REG_RAX, int(label not in self.failed))

    def free_vector(self, uc, address, size, data):
        assert self.arguments()[0] == 0

    def check_cookie(self, uc, address, size, data):
        assert self.arguments()[0] == self.get(COOKIE_RVA, "Q")[0]

    def build_entry(self, successors, conditional, postdom, cached, seen, unsuitable, failed, condition):
        self.heap_cursor, self.allocations = HEAP, {}
        self.block_checks, self.path_checks, self.instruction_checks = [], [], []
        self.unsuitable, self.failed = unsuitable, failed
        self.instruction_ids = {}
        self.seed_map(OWNER, tuple((block(i), node(i)) for i in range(4)), 16)
        self.seed_map(OWNER + 0x18, (), 16)
        self.seed_map(OWNER + 0x30, () if cached is None else ((block(0), cached),), 16)
        self.seed_map(OWNER + 0x48, ((block(0), 0),), 32)
        self.seed_map(SEEN, ((block(0), 0),) if seen else (), 8)
        self.seed_map(POSTDOM + 0x30, ((block(0), DOM_NODE),), 16)
        self.put(DOM_PARENT, "Q", block(3) if postdom else 0)
        for i in range(4):
            self.machine.mem_write(node(i), bytes(0xC0))
            self.put(node(i), "Q", block(i))
            self.put(node(i) + 0x10, "B", i == 0 and conditional)
            self.put(node(i) + 0x14, "I", 0xFE)
            self.put(node(i) + 0x88, "QII", node(i) + 0x98, 0, 2)
            self.put(block(i) + 0x68, "Q", FUNCTION)
            begin = self.reserve(0x60) if i < 3 else 0
            self.put(block(i), "2Q", begin, begin + (0x60 if begin else 0))
            if i in (1, 2):
                for j in range(3):
                    self.put(begin + 32 * j, "I", 0xB04)
                    self.instruction_ids[begin + 32 * j] = i, j
        inst, = self.get(block(0), "Q")
        operands = self.reserve(32)
        self.put_instruction(inst, inst + 0x20, 0xB04, 0, 0x1000, ())
        self.put_instruction(inst + 0x20, operands, 0x797 if conditional else 0x7AB, 0, 0x1001,
                             ((SYMBOL, 0), (IMMEDIATE, condition)))
        self.put_instruction(inst + 0x40, inst + 0x60, 3, 0, 0x1002, ())
        edges = self.reserve(16) if successors else 0
        for i, label in enumerate(successors):
            self.put(edges + i * 8, "Q", block(label))
        self.put(block(0) + 0x28, "QI", edges, len(successors))
        result = self.call(ENTRY, ((UC_X86_REG_RCX, OWNER), (UC_X86_REG_RDX, block(0)), (UC_X86_REG_R8, SEEN)),
                           count=30_000)
        assert result in (0, node(0))
        cached_entry = self.map_entries(OWNER + 0x30, 16)[block(0)]
        assert self.get(cached_entry + 8, "B") == (bool(result),)
        visited = block(0) in self.map_entries(SEEN, 8)
        assert not seen or visited
        code, = self.get(node(0) + 0x14, "I")
        assessed = not seen and visited
        assert code == (condition if result and assessed else 0xFE)
        block_cache = self.map_entries(OWNER + 0x18, 16)
        assert set(block_cache) == {block(label) for label in self.block_checks}
        for label in self.block_checks:
            assert self.get(block_cache[block(label)] + 8, "B") == (label not in unsuitable,)
        second, first = self.get(node(0) + 0x68, "2Q")
        assert all(slot in (0, node(3)) for slot in (first, second))
        direct = (bool(first), bool(second)) if result and assessed else ()
        assert self.get(node(3) + 0x90, "I") == (sum(direct),)
        if direct:
            assert self.get(node(3) + 0x98, f"{sum(direct)}Q") == (node(0),) * sum(direct)
        return RegionEntry(bool(result), assessed, tuple(self.block_checks), tuple(self.path_checks), direct)


def compare(image):
    probe = MispredictRegionProbe(image)
    digest = hashlib.sha256()
    totals = dict(entries=0, accepted=0, direct_edges=0, block_checks=0, instruction_checks=0,
                  path_checks=0, prior_cache_hits=0)
    shapes = ((1, 2), (2, 1), (1, 3), (3, 2), (3, 3), (2, 2), (1,), ())
    failures = tuple(frozenset(row) for row in ((), (1,), (2,), (1, 2)))
    for successors, conditional, postdom, cached, seen, unsuitable, failed in product(
        shapes, (False, True), (False, True), (None, False, True), (False, True), failures, failures,
    ):
        condition = (totals["entries"] * 7 + 9) % 16
        actual = probe.build_entry(successors, conditional, postdom, cached, seen, unsuitable, failed, condition)
        expected = assess_region_entry(conditional, successors, 3 if postdom else None, cached, seen, unsuitable, failed)
        assert actual == expected, (successors, conditional, postdom, cached, seen, unsuitable, failed, actual, expected)
        scanned = tuple((label, index) for label in dict.fromkeys(actual.block_checks)
                        for index in range(2 if label in unsuitable else 3))
        assert tuple(probe.instruction_checks) == scanned
        digest.update(json.dumps((actual, scanned)).encode())
        totals["entries"] += 1
        totals["accepted"] += actual.admitted
        totals["direct_edges"] += sum(actual.direct_edges)
        totals["block_checks"] += len(actual.block_checks)
        totals["instruction_checks"] += len(scanned)
        totals["path_checks"] += len(actual.path_checks)
        totals["prior_cache_hits"] += actual.admitted and not actual.assessed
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
