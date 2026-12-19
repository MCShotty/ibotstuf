"""Replay the Intel image writer's final branch displacements."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RDX,
)

from ibot.reference.x86_relaxation import pc_relative_displacement
from .audit_intel_branch_layout import CASCADE, SETUP, BranchLayoutProbe, branch_encoding, layout_cases
from .audit_intel_function_data import CONTROLLER, MC_CONTEXT
from .audit_intel_function_data_emission import IMAGE_BASE, LAYOUT_BASE, RESOLVE, RESOLVED, WRITER
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_emission import BACKEND_VTABLE, BACKEND_DATA, SHARED_PAGES


BIND, BOUND = 0x157412, 0x157030
CHECK_QUEUE = 0x157A79
EVALUATE = 0x30AB30
RANGES = {
    "bind_branch_fixup_address": (BIND, 0x157441),
    "evaluate_and_write_branch_fixups": (0x15840C, 0x15867F),
    "write_near_branch_and_check_target_maps": (0x158697, 0x15887F),
    "record_near_branch_relocation": (0x1589D2, 0x158A38),
    "branch_relocation_handoff": (0x158CA1, 0x158CA6),
    "evaluate_fixup": (EVALUATE, 0x30AE33),
    "evaluate_assembler_expression": (0x2B7B60, 0x2B825E),
    "evaluate_expression_for_fixup": (0x2B8D50, 0x2B8D6C),
    "combine_symbol_arithmetic": (0x2BC780, 0x2BC8EC),
    "try_to_fold_symbol_difference": (0x2BC3A0, 0x2BC780),
    "check_symbol_definition": (0x2BC250, 0x2BC2A9),
    "get_symbol_fragment": (0x28BF60, 0x28BFAC),
    "symbol_layout_address": (0x30D140, 0x30D30A),
    "ensure_section_layout": (0x30C050, 0x30C15D),
    "get_fixup_kind": (0x76F860, 0x76F88E),
    "should_force_relocation": (0x76F890, 0x76F89C),
}
ASSEMBLER, BACKEND, MC_WRITER, MC_WRITER_TABLE, CAN_RESOLVE, FRAGMENT, SECTION, EXTERNAL_MAP = (
    SETUP + offset for offset in (0x600, 0x800, 0x820, 0x860, 0x8A0, 0x8C0, 0x900, 0x980)
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x157438, "mov", "qword ptr [rax + 8], rcx"),
        (0x158476, "call", "0x30ab30"), (0x15854C, "mov", "byte ptr [rcx + rdx], al"),
        (0x15875D, "mov", "dword ptr [rcx + rdx], eax"),
        (0x30AD7F, "sub", "qword ptr [r15], rax"),
        (0x15858A, "mov", "edx, 3"), (0x158A2E, "mov", "edx, 1"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, synthetic_inputs=["mapped local branch labels", "already laid-out section and fragment",
                                                 "object-writer callback for same-fragment targets"])


class NativeBranchResolver:
    def install_branch_resolver(self, image, controller):
        for start, stop in (BACKEND_DATA["x86_fixup_catalog"], SHARED_PAGES["generic_fixup_catalog"]):
            self.machine.mem_write(start, read_rva(image, start, stop - start))
        self.put(BACKEND_VTABLE + 0x38, "2Q", 0x76F860, 0x76F890)
        self.put(BACKEND, "Q", BACKEND_VTABLE)
        self.put(ASSEMBLER, "4Q", MC_CONTEXT, BACKEND, 0, MC_WRITER)
        self.put(MC_WRITER, "Q", MC_WRITER_TABLE)
        self.put(MC_WRITER_TABLE + 0x20, "Q", CAN_RESOLVE)
        self.machine.mem_write(CAN_RESOLVE, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.is_local_target, begin=CAN_RESOLVE, end=CAN_RESOLVE)
        self.put(controller + 0x218, "Q", FRAGMENT)
        self.put(controller + 0x348, "2Q", EXTERNAL_MAP, 0)
        self.put(FRAGMENT + 8, "Q", SECTION)
        self.put(SECTION + 0x30, "B", 4)
        put_address_tree(self, EXTERNAL_MAP, ())

    def is_local_target(self, uc, address, size, data):
        symbol, fragment = uc.reg_read(UC_X86_REG_R8), uc.reg_read(UC_X86_REG_R9)
        assert fragment == FRAGMENT and self.get(symbol, "Q") == (FRAGMENT,)
        self.local_resolutions += 1
        uc.reg_write(UC_X86_REG_RAX, 1)


class BranchFixupProbe(NativeBranchResolver, BranchLayoutProbe):
    code_ranges = {**BranchLayoutProbe.code_ranges, **RANGES, "check_pending_fixup_index": (CHECK_QUEUE, RESOLVE)}

    def __init__(self, image):
        super().__init__(image)
        self.install_branch_resolver(image, CONTROLLER)

    def fix_branches(self, blocks, *, prefix, fragment_offset, image_base=IMAGE_BASE):
        self.put(CONTROLLER + 0x2B8, "Q", image_base)
        layout, _, changes = self.layout(blocks)
        metadata = self.read_tree(self.get(CONTROLLER + 0x358, "Q")[0])
        instruction_at = {coordinate: instruction for instruction, coordinate in self.coordinates.items()}
        self.machine.mem_write(WRITER, bytes(0x1A0))
        self.put(FRAGMENT + 0x10, "Q", fragment_offset)
        self.put(FRAME + 0x280, "Q", ASSEMBLER)
        pending, locations, predicted_rows = [], [], []
        for i, (block, (_, offset, forms)) in enumerate(zip(blocks, layout)):
            relative = prefix + offset + block.preceding_bytes
            for j, (branch, short) in enumerate(zip(block.branches, forms)):
                instruction = instruction_at[i, j]
                descriptor = metadata[instruction]
                operand, = self.get(instruction + 0x10, "Q")
                expression, = self.get(operand + 8, "Q")
                symbol, = self.get(expression + 0x10, "Q")
                target_address = LAYOUT_BASE + prefix + layout[branch.target][1]
                self.put(symbol, "QI12xQ", FRAGMENT, 0x1000, target_address)
                self.run_span(BIND, BOUND, ((UC_X86_REG_R12, descriptor), (UC_X86_REG_R13, relative)))
                _, field_offset, _, addend = branch_encoding(branch.kind, short, branch.condition)
                start = LAYOUT_BASE + relative
                field_address = start + field_offset
                fixup, = self.get(descriptor, "Q")
                assert self.get(fixup + 8, "Q") == (field_address,)
                predicted_rows.append((3 if short else 1, 1, 1, target_address - image_base,
                                       start - image_base, field_address - image_base, -addend))
                pending.append(instruction)
                locations.append((descriptor, branch, short, start, target_address))
                relative += field_offset - addend
        queue = self.reserve(8 * len(pending)) if pending else 0
        if pending:
            self.put(queue, f"{len(pending)}Q", *pending)
        self.put(CONTROLLER + 0x300, "3Q", queue, queue + 8 * len(pending), queue + 8 * len(pending))
        self.local_resolutions = 0
        self.run_span(CHECK_QUEUE, RESOLVED, ((UC_X86_REG_RDX, 0), (UC_X86_REG_RBX, FRAME + 0x2A0)))
        assert not self.diagnostics and self.local_resolutions == len(pending)
        assert self.data_rows(WRITER + 0xF0) == predicted_rows and not self.data_rows(WRITER + 0xD8)
        fixed = []
        for descriptor, branch, short, start, target in locations:
            output, length = self.get(descriptor + 0x10, "2Q")
            data, field, _, addend = branch_encoding(branch.kind, short, branch.condition)
            displacement = pc_relative_displacement(target, start + field, -addend)
            expected = data[:field] + displacement.to_bytes(-addend, "little", signed=True)
            actual = bytes(self.machine.mem_read(output, length))
            assert actual == expected
            fixed.append((actual, start, target, short, branch.kind))
        return fixed, changes, layout


def compare(image):
    probe = BranchFixupProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    counts = dict(layout_cases=0, short_fixups=0, near_fixups=0, relocation_rows=0)
    for blocks, prefix, fragment in product(layout_cases(), (0, 49), (0, 0x711)):
        fixed, changes, _ = probe.fix_branches(blocks, prefix=prefix, fragment_offset=fragment)
        for encoded, address, target, short, kind in fixed:
            branch, = decoder.disasm(encoded, address)
            assert branch.size == len(encoded) and branch.mnemonic == ("je" if kind == 0 else "jmp")
            assert int(branch.op_str, 16) == target
            counts["short_fixups" if short else "near_fixups"] += 1
        counts["layout_cases"] += 1
        counts["relocation_rows"] += len(fixed)
        if blocks == CASCADE and prefix == 0 and fragment == 0:
            assert len(changes) == 2
            counts["cascade_final_branches"] = [data.hex() for data, *_ in fixed]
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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
