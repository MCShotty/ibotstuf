"""Replay the register and stack entries Intel seeds before dependency analysis."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8

from ibot.reference.false_dependencies import DEPENDENCY_GPRS, DEPENDENCY_VECTOR_REGISTERS, false_dependency_resources
from .audit_intel_false_dep_register_reads import CONTEXT, RegisterReadProbe
from .audit_intel_false_dep_scalar_merge import MRI
from .audit_intel_icp_index_vector import HEAP
from .audit_intel_icp_live_transfer import REGISTER_COUNT, RANGES as MASK_RANGES
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import VTABLE, map_ranges


INITIALIZE, GPRS, VECTOR = 0x370660, 0x39FCE0, 0x39FFC0
ARENA = 0x5640000
OUTPUT, STACK_SLOTS, TREE = ARENA, ARENA + 0x100, ARENA + 0x200
RANGES = {
    "initialize_dependency_resources": (INITIALIZE, 0x37107B),
    "x86_general_register_mask": (GPRS, 0x39FFB6),
    "x86_vector_register_mask": (VECTOR, 0x3A0092),
    "fill_register_mask": MASK_RANGES["fill_words"],
    "initialize_register_map": (0x36FAF0, 0x36FB18),
    "initialize_stack_resource_map": (0x36FF70, 0x36FF98),
    "initialize_dependency_links": (0x36B070, 0x36B098),
    "move_dependency_links": (0x36B3F0, 0x36B45C),
    "grow_register_resource_map": (0x36FA00, 0x36FAEA),
    "relocate_register_resources": (0x36F890, 0x36F9F9),
    "find_register_resource": (0x379380, 0x379440),
    "grow_stack_resource_map": (0x36FE80, 0x36FF6B),
    "relocate_stack_resources": (0x36FD10, 0x36FE73),
    "find_stack_resource": (0x3792D0, 0x379380),
}
METHODS = ((0x638, GPRS), (0x640, VECTOR))


def observe(path, image, names):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for slot, method in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == base + method
    gprs = tuple(names[inst.operands[1].imm] for site, inst in sorted(instructions.items())
                 if GPRS <= site < 0x39FED1 and inst.mnemonic == "mov" and inst.op_str.startswith("edx, "))
    assert gprs == DEPENDENCY_GPRS
    for site, mnemonic, operands in (
        (0x370709, "mov", "r8b, 1"), (0x37070F, "call", "qword ptr [rax + 0x638]"),
        (0x370B15, "call", "qword ptr [rax + 0x640]"), (0x370E72, "lea", "rdx, [rbx + 0x1c]"),
        (0x370E94, "call", "0x3792d0"), (0x370F26, "mov", "eax, dword ptr [rbx + 0x1c]"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, methods=METHODS, general_register_roots=gprs, vector_registers=DEPENDENCY_VECTOR_REGISTERS,
                synthetic_inputs=["decoded register alias caches", "stack slot tree", "runtime allocation"])


class ResourceSeedProbe(RegisterReadProbe):
    max_allocation_size = 0x8000

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(CONTEXT + 0x3F0, "Q", MRI)
        self.put(MRI + 8, "I", REGISTER_COUNT)
        for slot, method in METHODS:
            self.put(VTABLE + slot, "Q", method)

    def initialize(self, slots):
        self.heap_cursor, self.allocations = HEAP, {}
        ordered = tuple(sorted(set(slots)))
        keys = put_address_tree(self, TREE, ((i, 0) for i in range(len(ordered))), stride=0x40)
        for index, (offset, width) in enumerate(ordered):
            self.put(keys[index] - 12, "2i", offset, width)
        self.put(STACK_SLOTS + 0x30, "2Q", TREE, len(ordered))
        tree_data = bytes(self.machine.mem_read(TREE, 0x40 * (len(ordered) + 1)))
        result = self.call(INITIALIZE, ((UC_X86_REG_RCX, OUTPUT), (UC_X86_REG_RDX, CONTEXT),
                                        (UC_X86_REG_R8, STACK_SLOTS)), count=140_000)
        assert result == OUTPUT and self.get(OUTPUT, "Q") == (0,)
        assert self.machine.mem_read(TREE, len(tree_data)) == tree_data
        resources = []
        live_allocations = {}
        for header, key_type, empty in ((OUTPUT + 8, "H", 0xFFFF), (OUTPUT + 0x20, "i", 0x7FFFFFFF)):
            data, size, deleted, capacity = self.get(header, "Q3I")
            assert deleted == 0
            keys = set()
            for i in range(capacity):
                row = data + 72 * i
                key, = self.get(row, key_type)
                if key != empty:
                    assert self.get(row + 8, "8Q") == (0,) * 8
                    keys.add(key)
            assert len(keys) == size
            resources.append(frozenset(keys))
            if capacity:
                live_allocations[data] = 72 * capacity
        assert self.allocations == live_allocations
        return tuple(resources)


def compare(image, probe):
    names, aliases, _ = decode_aliases(image)
    digest = hashlib.sha256()
    totals = dict(cases=0, register_resources=0, stack_resources=0, multiple_widths_at_same_offset=0)
    for count, base, step, widths in product(
        (0, 1, 4, 16), (-4096, -16, 0, 1048), (1, 8), ((8,), (1, 2, 4, 8, 16)),
    ):
        slots = tuple((base + index * step, width) for index in range(count) for width in widths)
        expected = false_dependency_resources(names, aliases, slots)
        actual = probe.initialize(slots)
        assert actual == expected, (count, base, step, widths, actual, expected)
        regs, offsets = actual
        totals["cases"] += 1
        totals["register_resources"] += len(regs)
        totals["stack_resources"] += len(offsets)
        totals["multiple_widths_at_same_offset"] += len(slots) - len(offsets)
        digest.update(json.dumps((slots, sorted(regs), sorted(offsets))).encode())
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
    probe = ResourceSeedProbe(image)
    result = dict(sha256=digest, **observe(args.dll, image, probe.names), comparison=compare(image, probe))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
