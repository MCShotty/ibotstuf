"""Replay Intel's memory-profile aggregation for data reordering."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_index_fetch import ENTRIES, KEY, STRING_HASH, TABLE
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_map_adder_annotations import POINTER_MASK, MapAdderAnnotationProbe
from .audit_intel_map_adder_records import ANNOTATION_NAME, ANNOTATION_TAG, BUILDER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


COLLECT, REPORT = 0x389A90, 0x38A165
ALIGNED_ALLOCATE, VIRTUAL_METHODS = 0x281280, 0x5F00000
HEAP_STACK_NAME = 0x1F33FD0
RANGES = {
    "accumulate_memory_counts_through_all_functions": (COLLECT, REPORT),
    "find_end_of_owned_blocks": (0x338370, 0x338389),
    "read_memory_access_profile": (0x35F320, 0x35F4B1),
    "initialize_ordered_counts": (0x35F9F0, 0x35FA0C),
    "insert_data_root": (0x38DCB0, 0x38DF5D),
    "grow_ordered_counts": (0x38D350, 0x38D4B5),
    "find_ordered_counts_key": (0x38E790, 0x38E8A7),
    "add_jump_table_section_key": (0x38D4D0, 0x38D677),
    "read_data_section_name": (0x7D1950, 0x7D1972),
    "hash_section_name": (0x2BF120, 0x2BF141),
}
BLOCKS = (tuple(range(7)), (3, 4, 5, 6, 0, 1, 2), (0, 2, 4, 6, 1, 3, 5))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x389B03], 1) == ANNOTATION_NAME
    assert rip_target(instructions[0x389BD5], 1) == HEAP_STACK_NAME
    assert image.get_string_at_rva(HEAP_STACK_NAME) == b"Heap/stack"
    for site, mnemonic, operands in (
        (0x389B14, "cmp", "byte ptr [rcx + 0x102], 0"), (0x389B9F, "call", "0x35f320"),
        (0x389BE3, "mov", "r12, qword ptr [rdx + 0x10]"), (0x389C42, "call", "0x38dcb0"),
        (0x389C56, "add", "qword ptr [rcx + 0x18], rax"), (0x389C6F, "call", "0x7d1950"),
        (0x389EA8, "call", "0x38d4d0"), (0x38A08A, "add", "r15, qword ptr [rdx + 0x10]"),
    ):
        entry = instructions[site]
        assert (entry.mnemonic, entry.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["two functions with independent profile flags",
                                         "native MAPAdder records and supplied data and heap or stack records",
                                         "BinaryData parent pointers and object and jump table virtual methods",
                                         "runtime locks, allocation and byte movement"])


class ReorderDataCountProbe(MapAdderAnnotationProbe):
    def __init__(self, image):
        super().__init__(image)
        self.locked = False
        map_ranges(self.machine, image, (*RANGES.values(), (0x2BF000, 0x2C1000),
                                        (ALIGNED_ALLOCATE, ALIGNED_ALLOCATE + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((HEAP_STACK_NAME, HEAP_STACK_NAME + 11),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_write(ALIGNED_ALLOCATE, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.allocate, begin=ALIGNED_ALLOCATE, end=ALIGNED_ALLOCATE)
        self.machine.mem_map(VIRTUAL_METHODS, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_write(VIRTUAL_METHODS, b"\x31\xc0\xc3\xcc\xb8\x01\x00\x00\x00\xc3")

    def seed_profile_name(self):
        self.machine.mem_write(TABLE, bytes(0x80))
        self.put(BUILDER + 0x70, "Q4I", TABLE, 8, 1, 0, 12)
        self.put(TABLE + 64, "Q", 2)
        self.put(KEY, "2Q", ANNOTATION_NAME, 19)
        digest = self.call(STRING_HASH, ((UC_X86_REG_RCX, KEY),))
        self.put(ENTRIES, "QI", 19, ANNOTATION_TAG)
        self.machine.mem_write(ENTRIES + 12, b"MemoryAccessProfile\0")
        self.put(TABLE + 8 * (digest & 7), "Q", ENTRIES)
        self.put(TABLE + 72 + 4 * (digest & 7), "I", digest)

    def data_vtables(self):
        tables = self.reserve(0x30)
        self.put(tables + 8, "2Q", VIRTUAL_METHODS, VIRTUAL_METHODS + 4)
        self.put(tables + 0x20, "2Q", VIRTUAL_METHODS + 4, VIRTUAL_METHODS)
        return tables, tables + 0x18

    def data_objects(self, leaf):
        plain_table, jump_table = self.data_vtables()
        read_only, = self.get(leaf + 0x28, "Q")
        alias, unwind = self.reserve(0x50), self.reserve(0x50)
        for section, name in ((alias, b".rdata"), (unwind, b".pdata")):
            self.machine.mem_write(section + 8, name + b"\0")
            self.put(section + 0x18, "2Q", len(name), 15)
        objects = {name: self.reserve(0x60) for name in ("root", "jump", "nested_jump", "jump_child", "other")}
        objects["leaf"] = leaf
        for name, parent, section, jump in (
            ("root", None, read_only, False), ("leaf", "root", read_only, False),
            ("jump", "root", alias, True), ("nested_jump", "leaf", read_only, True),
            ("jump_child", "jump", alias, False), ("other", None, unwind, False),
        ):
            self.put(objects[name], "2Q", jump_table if jump else plain_table, objects.get(parent, 0))
            self.put(objects[name] + 0x28, "Q", section)
        return objects

    def split_functions(self, function, flags):
        context, = self.get(function + 0xA0, "Q")
        owned, = self.get(function + 0x3E0, "Q")
        stride = 0x500
        tree = self.reserve((len(flags) + 1) * stride)
        nodes = put_address_tree(self, tree, ((0x4000, 0), (0x5000, 0)), stride=stride)
        for i, (node, flag, blocks) in enumerate(zip(nodes.values(), flags, (3, 4), strict=True)):
            self.machine.mem_write(node, bytes(self.machine.mem_read(function, 0x440)))
            self.put(node + 0x102, "B", flag)
            self.put(node + 0x3E0, "Q2I", owned + 24 * i, blocks, blocks)
        self.put(context + 0xB0, "2Q", tree, len(flags))
        return context

    def collect(self, width, count, order, flags, address_bias):
        function, state, _, leaf, instructions = self.prepare_inputs(
            b"DATAat0x1234", b".rdata", True, ((count, 1),) * len(order), width, 0, with_profile=False,
        )
        self.prepare_owner_arena(instructions)
        self.visit(state, function)
        self.visit(state, function)
        objects = self.data_objects(leaf)
        rows = (
            (("leaf", 0 if count == UNKNOWN_COUNT else count & 0xFFFFFFFF),) * 2,
            (("jump", 9),), (("nested_jump", 32), ("other", 0)), ((None, 11),),
            (("jump_child", 0xFFFFFFFF), ("other", 7)), (), (),
        )
        for code, row in zip(instructions, order, strict=True):
            tagged = self.instruction(code)[3][-1][1]
            owner = tagged & POINTER_MASK
            if row == 0:
                assert self.records(owner, leaf)[0] == ((0x1234, rows[0][0][1]),) * 2
            elif row == 5:
                self.put(code + 0x18, "I", 6)
            else:
                pointer, = self.get(owner + 0x10, "Q")
                self.put(owner + 0x18, "I", len(rows[row]))
                for i, (name, weight) in enumerate(rows[row]):
                    self.put(pointer + 24 * i, "3Q", objects.get(name, 0), address_bias + 17 * i, weight)

        context = self.split_functions(function, flags)
        self.seed_profile_name()
        state = self.reserve(0x60)
        sentinel = self.seed_pointer_table(state + 0x10)
        self.put(self.stack_pointer, "Q", 0)
        self.machine.reg_write(UC_X86_REG_RSP, self.stack_pointer)
        self.machine.reg_write(UC_X86_REG_RCX, state)
        self.machine.reg_write(UC_X86_REG_RDX, context)
        self.machine.ctl_flush_tb()
        self.machine.emu_start(COLLECT, REPORT, count=500_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == REPORT and not self.locked

        keys = {pointer: name for name, pointer in objects.items()}
        totals, node = {}, self.get(sentinel, "Q")[0]
        while node != sentinel:
            node, _, key, total = self.get(node, "4Q")
            assert key in keys and keys[key] not in totals
            totals[keys[key]] = total
        assert self.get(state + 0x20, "Q") == (len(totals),)
        sp = self.machine.reg_read(UC_X86_REG_RSP)
        frame = self.machine.reg_read(UC_X86_REG_RBP)
        sections = self.section_totals(sp + 0x48)
        jump_tables = self.section_totals(frame)
        total, = self.get(sp + 0x58, "Q")
        return rows, dict(roots=totals, sections=sections, jump_tables=jump_tables, total=total)

    def section_totals(self, vector):
        pointer, size, capacity = self.get(vector, "Q2I")
        assert size <= capacity
        sections = []
        for i in range(size):
            text, length, total = self.get(pointer + 24 * i, "3Q")
            assert length <= 10
            sections.append((self.machine.mem_read(text, length).decode("ascii"), total))
        return sections


def expected_totals(rows, order, flags):
    roots, sections, jumps, total = {}, {}, {}, 0
    roots_by_name = {"leaf": "root", "jump": "jump", "nested_jump": "root", "jump_child": "jump", "other": "other"}
    for block, function in enumerate((0, 0, 0, 1, 1, 1, 1)):
        if not flags[function]:
            continue
        for name, count in rows[order[block]]:
            section = "Heap/stack" if name is None else ".pdata" if name == "other" else ".rdata"
            root = roots_by_name.get(name)
            if root is not None:
                roots[root] = roots.get(root, 0) + count
            if root == "jump":
                jumps[section] = jumps.get(section, 0) + count
            sections[section] = sections.get(section, 0) + count
            total += count
    return dict(roots=roots, sections=list(sections.items()), jump_tables=list(jumps.items()), total=total)


def compare(image):
    probe = ReorderDataCountProbe(image)
    cases, maximum, witnesses = 0, 0, []
    for width, count, order, flags, address in product(
        (4, 8), (11, UNKNOWN_COUNT, 0x100000011), BLOCKS, tuple(product((0, 1), repeat=2)), (0, 0xFEDCBA9876543210),
    ):
        rows, actual = probe.collect(width, count, order, flags, address)
        assert actual == expected_totals(rows, order, flags), (count, order, flags, actual)
        cases += 1
        maximum = max(maximum, actual["total"])
        if width == 8 and count == 11 and not address:
            witnesses.append(dict(order=order, function_flags=flags, **actual))
    return dict(cases=cases, maximum_total=maximum, witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
