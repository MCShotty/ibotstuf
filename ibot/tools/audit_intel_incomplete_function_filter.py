"""Replay the optional Intel filter for incomplete function control flow."""

import argparse
from dataclasses import dataclass
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_application_presets import HEAP
from .audit_intel_icp_builders import VTABLE
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_profile_branch_cleanup import BranchCleanupProbe
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, map_ranges


ENTRY, DONE, INSERT = 0x167510, 0x16775C, 0x16D7B0
FRAME, FUNCTION_TREE, BASE = 0x5740000, 0x5741000, 0x140000000
SETTING_SLOT = 0x248
METHODS = ((VTABLE, 0x68, 0x39A110), (VTABLE, 0xE8, 0x39A180), (VTABLE, 0xE0, 0x39A130),
           (ANALYSIS_VTABLE, 0x40, 0x2DB6D0), (ANALYSIS_VTABLE, 0x38, 0x2DB6B0))
RANGES = {
    "select_functions_with_incomplete_control_flow": (ENTRY, DONE),
    "find_last_non_pseudo_instruction": (0x2C4550, 0x2C45D7),
    "check_function_state": (0x2C5C40, 0x2C5C5B),
    "read_isa_return_property": (0x39A180, 0x39A18B),
    "read_return_bit_from_x86_descriptor": (0x2DB6D0, 0x2DB6EB),
    "queue_function_address": (INSERT, 0x16D8D8),
    "rebalance_queued_addresses": (0x16F160, 0x16F372),
}


@dataclass(frozen=True)
class Block:
    forms: tuple[str, ...]
    successors: int = 0
    predecessors: int = 1
    handlers: int = 0
    landing_pad: int = 0

    def incomplete(self, state):
        tail = next((form for form in reversed(self.forms) if form != "cfi"), None)
        return (self.successors == 0 and self.predecessors != 0 and self.handlers == 0 and self.landing_pad == 0
                and state in (1, 2, 3, 4) and tail not in (None, "return", "call", "tail"))


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, {**RANGES, "initialize_incomplete_filter": (0x65F49, 0x65FA9)})
    assert rip_target(code[ENTRY], 1) == OPTIONS_GLOBAL
    assert image.get_string_at_rva(rip_target(code[0x65F68], 1)) == b"Settings::DoFilterIncompleteFunc"
    assert code[0x65F50].operands[1].imm == 0
    image_base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, method in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (image_base + method,)
    for site, operands in (
        (0x167517, "rax, qword ptr [rax + 0x248]"), (0x167522, "0x16775c"),
        (0x1675A6, "0x2c4550"), (0x1675AB, "dword ptr [r15 + 0x30], 0"),
        (0x1675B2, "dword ptr [r15 + 0x20], 0"), (0x1675BD, "dword ptr [r15 + 0x50], 0"),
        (0x1675C9, "byte ptr [r15 + 0xb0], 0"), (0x16761C, "qword ptr [rax + 0xe8]"),
        (0x16764E, "qword ptr [rax + 0xe0]"), (0x167684, "0x16d7b0"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class IncompleteFilterProbe(BranchCleanupProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(FRAME, 0x9000)
        self.machine.mem_map(OPTIONS_GLOBAL & -0x1000, 0x1000)
        self.machine.hook_add(UC_HOOK_CODE, self.note_block, begin=0x1675A6, end=0x1675A6)

    def note_block(self, vm, address, size, data):
        self.visited.append(self.block_ids[vm.reg_read(UC_X86_REG_RCX)])

    def block(self, owner, shape):
        block = self.reserve(0xB8)
        self.put(block + 0x68, "Q", owner)
        self.put(block + 0x20, "I", shape.predecessors)
        self.put(block + 0x30, "I", shape.successors)
        self.put(block + 0x50, "I", shape.handlers)
        self.put(block + 0xB0, "B", shape.landing_pad)
        storage = self.reserve(32 * len(shape.forms)) if shape.forms else 0
        self.put(block, "3Q", storage, storage + 32 * len(shape.forms), storage + 32 * len(shape.forms))
        for index, form in enumerate(shape.forms):
            opcode, operands = self.instruction(form)
            arguments = self.reserve(16 * len(operands)) if operands else 0
            self.put(storage + 32 * index, "IIQQII", opcode, 0, 0, arguments, len(operands), len(operands))
            for i, operand in enumerate(operands):
                self.put(arguments + 16 * i, "B7xQ", *operand)
        return block

    def queued(self, head):
        first, root, last = self.get(head, "3Q")
        keys, nodes, visited = [], [], set()

        def walk(node, parent):
            if node == head:
                return 1
            assert node not in visited and self.allocations[node] == 0x28
            visited.add(node)
            left, actual_parent, right, color, key = self.get(node, "3QB7xQ")
            assert actual_parent == parent and color in (0, 1)
            if color == 0:
                assert self.get(left + 0x18, "B") == self.get(right + 0x18, "B") == (1,)
            height = walk(left, node)
            keys.append(key - BASE)
            nodes.append(node)
            assert walk(right, node) == height
            return height + color

        assert self.get(root + 0x18, "B") == (1,)
        walk(root, head)
        assert self.get(FRAME + 0x148, "Q") == (len(keys),)
        assert (first, last) == ((nodes[0], nodes[-1]) if nodes else (head, head))
        return keys

    def choose(self, functions, initial, option):
        self.heap, self.allocations = HEAP, {}
        self.visited, self.block_ids = [], {}
        self.machine.mem_write(FUNCTION_TREE, bytes(0x8000))
        context, engine = self.reserve(0x3F0), self.reserve(0x228)
        self.seed_builder(context, False)
        self.seed_methods()
        table, = self.get(self.builder, "Q")
        analysis, = self.get(self.builder + 0x50, "Q")
        analysis_table, = self.get(analysis, "Q")
        self.put(table + 0xE8, "Q", 0x39A180)
        self.put(analysis_table + 0x40, "Q", 0x2DB6D0)
        self.put(context + 0xB0, "Q", FUNCTION_TREE)
        self.put(engine + 0x220, "Q", context)
        tree = put_address_tree(self, FUNCTION_TREE, ((BASE + rva, 0) for rva, _, _ in functions), stride=0x460)
        for rva, state, blocks in functions:
            function = tree[BASE + rva]
            self.put(function + 0x2B, "B", state)
            self.put(function + 0x60, "Q", BASE + rva)
            self.put(function + 0xA0, "Q", context)
            pointers = [self.block(function, shape) for shape in blocks]
            if pointers:
                array = self.reserve(8 * len(pointers))
                self.put(array, f"{len(pointers)}Q", *pointers)
                self.put(function + 0x3E0, "QI", array, len(pointers))
                self.block_ids.update((address, (rva, i)) for i, address in enumerate(pointers))

        head, key, result, options, setting = (self.reserve(size) for size in (0x28, 8, 16, 0x250, 0x38))
        self.put(head, "3QH", head, head, head, 0x101)
        self.put(FRAME + 0x140, "2Q", head, 0)
        self.put(FRAME + 0x1D0, "Q", engine)
        self.put(OPTIONS_GLOBAL, "Q", options)
        self.put(options + SETTING_SLOT, "Q", setting)
        self.put(setting + 0x30, "I", option)
        vm = self.machine
        for rva in initial:
            self.put(key, "Q", BASE + rva)
            vm.reg_write(UC_X86_REG_R8, key)
            self.call(INSERT, FRAME + 0x140, result)
        assert self.queued(head) == sorted(set(initial))

        selected, visited = [], []
        if option:
            for rva, state, blocks in sorted(functions):
                for index, block in enumerate(blocks):
                    visited.append((rva, index))
                    if block.incomplete(state):
                        selected.append(rva)
                        break
        vm.reg_write(UC_X86_REG_RBP, FRAME)
        vm.reg_write(UC_X86_REG_RSP, self.stack_pointer & -16)
        vm.emu_start(ENTRY, DONE, count=50000)
        assert vm.reg_read(UC_X86_REG_RIP) == DONE and self.visited == visited
        actual = self.queued(head)
        assert actual == sorted(set(initial) | set(selected))
        return dict(option=option, initially_queued=initial, selected=selected, queue=actual, visited=visited)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = IncompleteFilterProbe(image)
    shapes = [
        (1, (Block(("mov",)),)), (2, (Block(("mov", "cfi")),)),
        (3, (Block(("return", "cfi")),)), (4, (Block(("call",)),)),
        (1, (Block(("tail",)),)), (1, (Block(("jump",)),)),
        (1, (Block(("indirect",)),)), (1, (Block(("branch",)),)),
        (1, (Block(("int3",)),)), (1, (Block(("cfi", "cfi")),)),
        (1, (Block(()),)), (0, (Block(("mov",)),)), (5, (Block(("mov",)),)),
        (4, (Block(("mov",), successors=1),)), (3, (Block(("mov",), predecessors=0),)),
        (2, (Block(("mov",), handlers=1),)), (1, (Block(("mov",), landing_pad=1),)),
        (4, (Block(("return",)), Block(("mov",)), Block(("jump",)))), (1, ()),
    ]
    functions = tuple((0x100 + index * 0x80, state, blocks) for index, (state, blocks) in enumerate(shapes))
    cases = []
    for candidates, initial, mode in product((functions, ()), ((), (0x20, 0x100, 0xA00)), (0, 1, 0x100)):
        cases.append(probe.choose(candidates, initial, mode))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, setting="Settings::DoFilterIncompleteFunc", default=0,
                fixtures=[dict(rva=rva, state=state, blocks=[vars(block) for block in blocks])
                          for rva, state, blocks in functions], cases=cases,
                comparison=dict(runs=len(cases), blocks_visited=sum(len(case["visited"]) for case in cases),
                                flagged_functions=sum(len(case["selected"]) for case in cases)))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
