"""Verify the branch-address marks applied before Intel's pass dispatcher."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from ..reference.profile_records import BRANCH
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import DISPATCH_START, REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges
from .audit_package_profile_records import RecordAttachmentProbe


PASS_GATES, LAST_INSTRUCTION, OFFSET = 0x1762DC, 0x2C4550, 0x30EBC0
FUNCTION_TREE, PSEUDO_METHOD = 0x5600000, 0x5610000
PSEUDO = 0xFFFE
RANGES = {
    "mark_functions_with_matching_branch_sites": (DISPATCH_START, PASS_GATES),
    "find_last_non_pseudo_instruction": (LAST_INSTRUCTION, 0x2C45D7),
    "read_original_instruction_offset": (OFFSET, 0x30EC2B),
    "invoke_dispatcher_with_profile_marking": (0x18ABF3, 0x18AC01),
    "invoke_dispatcher_after_hardware_attachment": (0x18DAF8, 0x18DB12),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x18ABFA, "edx, edx"), (0x18ABFC, hex(DISPATCH_START)),
        (0x18DAFF, hex(0x1705E0)), (0x18DB0B, "dl, 1"), (0x18DB0D, hex(DISPATCH_START)),
        (0x175F17, "dl, dl"), (0x1760B9, hex(LAST_INSTRUCTION)),
        (0x1760DF, hex(OFFSET)), (0x1761F9, "byte ptr [rax + 0x50], 1"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class DispatchMarkProbe(RecordAttachmentProbe):
    def __init__(self, image):
        super().__init__(image)
        native = tuple(span for role, span in RANGES.items() if not role.startswith("invoke_"))
        map_ranges(self.machine, image, native, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(FUNCTION_TREE, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(PSEUDO_METHOD, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_write(PSEUDO_METHOD, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.is_pseudo, begin=PSEUDO_METHOD, end=PSEUDO_METHOD)

    def is_pseudo(self, vm, address, size, data):
        instruction = vm.reg_read(UC_X86_REG_RDX)
        opcode, = self.get(instruction, "I")
        vm.reg_write(UC_X86_REG_RAX, int(opcode == PSEUDO))

    def seed_block(self, function, offset, trailing):
        block, decoded = self.reserve(0x70), self.reserve(0x40)
        end = decoded + (0x40 if trailing is not None else 0x20)
        self.put(block, "2Q", decoded, end)
        self.put(block + 0x68, "Q", function)
        for instruction, address, opcode in ((decoded, offset, 0x454), (decoded + 0x20, trailing, PSEUDO)):
            self.put(instruction, "I", opcode)
            if address is not None:
                operands = self.reserve(0x20)
                self.put(operands, "B7xQB7xQ", 6, 0, 2, (6 << 56) | address)
                self.put(instruction + 0x10, "QI", operands, 2)
        return block

    def execute(self, base, sample_addresses, functions, mode):
        branch_records = b"".join(BRANCH.pack(0, 0, address, 0x800, 43, 1) for address in sample_addresses)
        outgoing, _, _ = self.attach(branch_records, b"", (base,), 0, base, 0x1000)
        assert set(outgoing) == {base + address for address in sample_addresses}
        profile = self.reserve(0x250)
        native_branch_tree, = self.get(self.output + 0x20, "Q")
        self.put(profile + 0x248, "Q", native_branch_tree)
        return self.mark(base, profile, functions, mode)

    def mark(self, base, profile, functions, mode):
        context, engine = self.reserve(0x3F0), self.reserve(0x298)
        self.put(engine + 0x220, "Q", context)
        self.put(engine + 0x288, "Q", profile)
        table, builder = self.reserve(0x70), self.reserve(8)
        self.put(table + 0x68, "Q", PSEUDO_METHOD)
        self.put(builder, "Q", table)
        self.put(context + 0x3E8, "Q", builder)
        self.put(context + 0xB0, "Q", FUNCTION_TREE)
        self.machine.mem_write(FUNCTION_TREE, bytes(0x4000))
        tree = put_address_tree(self, FUNCTION_TREE, ((base + start, 0) for start, _, _, _ in functions), stride=0x500)
        for relative, size, blocks, old in functions:
            function = tree[base + relative]
            node = function - 0x28
            self.put(node + 0x50, "B", old)
            self.put(node + 0x88, "2Q", base + relative, size)
            self.put(function + 0xA0, "Q", context)
            if blocks:
                pointers = [self.seed_block(function, offset, trailing) for offset, trailing in blocks]
                array = self.reserve(8 * len(blocks))
                self.put(array, f"{len(blocks)}Q", *pointers)
                self.put(node + 0x408, "QI", array, len(pointers))
        vm = self.machine
        for reg, value in ((UC_X86_REG_RCX, engine), (UC_X86_REG_RDX, mode), (UC_X86_REG_RSP, self.stack_pointer)):
            vm.reg_write(reg, value)
        vm.emu_start(DISPATCH_START, PASS_GATES, count=20000)
        assert vm.reg_read(UC_X86_REG_RIP) == PASS_GATES
        return [self.get(tree[base + start] + 0x28, "B")[0] for start, _, _, _ in functions]


def compare(image):
    probe = DispatchMarkProbe(image)
    controls = {
        "first_tail": ((0x101, 0x125), (1, 0, 0, 1)),
        "trailing_pseudo": ((0x107, 0x125), (0, 0, 0, 1)),
        "second_block_tail": ((0x104,), (1, 0, 0, 1)),
        "next_function_start": ((0x120,), (0, 1, 0, 1)),
        "range_end": ((0x128,), (0, 0, 0, 1)),
        "samples_below_all_functions": ((0x10,), (0, 0, 0, 1)),
        "no_blocks": ((0x145,), (0, 0, 0, 1)),
        "empty_profile": ((), (0, 0, 0, 1)),
    }
    functions = (
        (0x100, 0x10, ((1, 7), (4, None)), 0),
        (0x120, 8, ((None, 5),), 0),
        (0x140, 0x10, (), 0),
        (0x160, 0x10, ((6, None),), 1),
    )
    result = []
    for base, (name, (addresses, marked)), mode in product((0x140000000, 0x340000000), controls.items(), (0, 1, 0x100, 0x101)):
        flags = probe.execute(base, addresses, functions, mode)
        expected = [row[-1] for row in functions] if mode & 0xFF else list(marked)
        assert flags == expected, (name, mode, flags, expected)
        result.append(dict(base=base, control=name, mode=mode, flags=flags))
    return dict(cases=len(result), witnesses=result)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(dll_sha256=digest, ranges=observe(args.dll, image), comparison=compare(image),
                  fixtures=["native branch source address tree", "function extents and decoded instruction objects",
                            "x86 pseudo classification"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
