"""Evaluate the displaced PIC table load and replay Intel's runtime fixup."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP,
)

from ibot.reference.translation_metadata import apply_runtime_relocations
from .audit_intel_branch_fixup import ASSEMBLER, BIND, BOUND, FRAGMENT, BranchFixupProbe
from .audit_intel_branch_layout import BUILDER
from .audit_intel_function_data import BINARY_CONTEXT, CONTROLLER
from .audit_intel_function_data_emission import LAYOUT_BASE, RESOLVE, RESOLVED, WRITER
from .audit_intel_guard_absolute_relocation import OriginalAddressAnnotationReader
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_jump_annotations import TAGS
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pic_table_emission import ORIGINAL_BASE
from .audit_intel_runtime_relocations import RuntimeRelocationProbe
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import map_ranges


LOAD, FIXUP_KIND = 0xA77, 0x84
NAME, LITERAL = b"Mov32PICJumpTableMov", 0x1ED1E4D
TAG = TAGS[NAME]
RANGES = {
    "match_pic_load_annotation": (0x1588C5, 0x158931),
    "resolve_displaced_pic_load": (0x158B05, 0x158CA6),
    "can_fold_symbol_difference": (0x581C90, 0x581D5E),
    "get_symbol_fragment_for_difference": (0x2BC2B0, 0x2BC309),
    "symbol_difference_flags": (0x30C880, 0x30CA41),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x1588DA], 1) == LITERAL and image.get_string_at_rva(LITERAL) == NAME
    for site, mnemonic, operands in (
        (0x15891F, "call", "0x310a10"), (0x158C6F, "mov", "dword ptr [rcx + rdx], eax"),
        (0x158C87, "add", "rcx, qword ptr [rbp + 0xf0]"), (0x158C95, "mov", "edx, 4"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return ranges


class PicLoadWriter(OriginalAddressAnnotationReader, BranchFixupProbe):
    code_ranges = {**BranchFixupProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.install_address_annotation_reader(image)
        map_ranges(self.machine, image, ((LITERAL, LITERAL + len(NAME) + 1),), UC_PROT_READ, reuse_pages=True)
        self.offset_diagnostic = 0

    def begin_diagnostic(self, uc, address, size, data):
        caller, = self.get(uc.reg_read(UC_X86_REG_RSP), "Q")
        if caller == 0x11F05C:
            assert not self.offset_diagnostic
            self.offset_diagnostic = uc.reg_read(UC_X86_REG_RCX)
            self.diagnostics.append(caller)
            self.put(self.offset_diagnostic + 0x29, "B", 0)
        else:
            super().begin_diagnostic(uc, address, size, data)

    def end_diagnostic(self, uc, address, size, data):
        if uc.reg_read(UC_X86_REG_RCX) == self.offset_diagnostic:
            assert self.offset_diagnostic
            self.offset_diagnostic = 0
        else:
            super().end_diagnostic(uc, address, size, data)

    def resolve(self, operands, encoded, fixup, prefix, target_offset, anchor_rva, annotation, registered):
        self.cursor, self.allocations, self.locked = HEAP, {}, False
        self.diagnostics, self.local_resolutions = [], 0
        self.machine.mem_write(WRITER, bytes(0x1A0))
        self.put(CONTROLLER + 0x2B0, "2Q", LAYOUT_BASE, LAYOUT_BASE)
        self.put(CONTROLLER + 0x90, "Q", ORIGINAL_BASE)
        self.put(BINARY_CONTEXT + 0x3E8, "Q", BUILDER)
        self.put(FRAGMENT + 0x10, "Q", 0)
        self.put(FRAME + 0x280, "Q", ASSEMBLER)
        self.seed_name(registered, name=NAME, tag=TAG, literal=LITERAL)
        if annotation is not None:
            owner = self.reserve(0x10)
            self.put(owner, "QB", 0x1753EC8, int(annotation))
            operands = (*operands, (MARKER, 0), (IMMEDIATE, (TAG << 56) | owner))

        target, anchor, anchor_ref = self.reserve(0x28), self.reserve(0x28), self.reserve(0x20)
        instruction, desc = self.prepare_relative_instruction(LOAD, target, encoded, fixup.offset, fixup.kind, 0,
                                                              instruction_operands=operands)
        self.put(target, "QI12xQ", FRAGMENT, 0x1000, LAYOUT_BASE + target_offset)
        self.put(anchor, "QI12xQ", FRAGMENT, 0x1000, ORIGINAL_BASE + anchor_rva)
        self.put(anchor_ref, "B7xQQ", 2, 0, anchor)
        fixup_pointer, = self.get(desc, "Q")
        expression, = self.get(fixup_pointer, "Q")
        _, _, _, target_ref, _ = self.get(expression, "B3xI3Q")
        assert self.get(target_ref, "B7xQQ") == (2, 0, target)
        self.put(expression, "B3xI3Q", 0, 0x12, 0, target_ref, anchor_ref)

        head = self.reserve(2 * NODE_SIZE)
        put_address_tree(self, head, ((instruction, desc),))
        self.put(CONTROLLER + 0x358, "2Q", head, 1)
        self.put(FRAME + 0x3A8, "Q", CONTROLLER + 0x358)
        queue = self.reserve(8)
        self.put(queue, "Q", instruction)
        self.put(CONTROLLER + 0x300, "3Q", queue, queue + 8, queue + 8)
        self.run_span(BIND, BOUND, ((UC_X86_REG_R12, desc), (UC_X86_REG_R13, prefix)))
        self.run_span(RESOLVE, RESOLVED, ((UC_X86_REG_RAX, queue), (UC_X86_REG_RDX, 0), (UC_X86_REG_RBX, FRAME + 0x2A0)))
        assert not self.locked and not self.offset_diagnostic
        assert self.local_resolutions == 1 and not self.data_rows(WRITER + 0xD8)
        data, length = self.get(desc + 0x10, "2Q")
        assert length == len(encoded)
        return bytes(self.machine.mem_read(data, length)), tuple(self.data_rows(WRITER + 0xF0)), tuple(self.diagnostics)


def compare(image):
    encoder, writer, runtime = EmissionProbe(image), PicLoadWriter(image), RuntimeRelocationProbe(image)
    disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    disassembler.detail = True
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    groups = (("RDX", "RAX", "RCX"), ("R10", "R9", "R8"), ("R15", "R12", "R13"))
    offsets = ((0, 0), (0, 127), (0, 0x240), (0x110, -0x80), (0x110, 0), (0x110, 127), (0x110, 0x240))
    totals, witnesses, digest = Counter(), {}, hashlib.sha256()
    for names in groups:
        dst, base, index = ((REGISTER, registers[name]) for name in names)
        operands = dst, base, (IMMEDIATE, 4), index, (SYMBOL, EXPRESSION), (REGISTER, 0)
        encoder.set_instruction(LOAD, operands)
        encoded, fixup = encoder.encode()
        assert fixup.kind == FIXUP_KIND and fixup.addend == 0 and len(encoded) == fixup.offset + 4
        for (anchor, distance), prefix, (annotation, registered) in product(
            offsets, (0, 11), ((True, True), (False, True), (None, True), (True, False)),
        ):
            target = anchor + distance
            output, records, log = writer.resolve(operands, encoded, fixup, prefix, target, anchor, annotation, registered)
            value = LAYOUT_BASE - ORIGINAL_BASE + distance
            recognized = annotation is not None and registered
            wanted_log = (() if recognized else (0x158B18,)) + ((0x11F05C,) if distance < 0 else ())
            assert output == encoded[:fixup.offset] + struct.pack("<i", value)
            assert records == ((4, 1, 1, distance & 0xFFFFFFFF, prefix, prefix + fixup.offset, 0),)
            assert log == wanted_log, (log, wanted_log)
            totals.update(writer_runs=1, load_fixups=len(records), missing_tag_or_name=not recognized)
            digest.update(output + repr((records, log)).encode("ascii"))
            if not recognized:
                continue
            body = b"\x90" * prefix + encoded
            for original, delta in product(BASES, (-0x40000, 0, 0x40000)):
                translated = original + delta
                applied, moved = runtime.apply(records, (), original, translated, body=body)
                expected = bytearray(body)
                expected_applied = apply_runtime_relocations(expected, records, (), original, translated)
                assert applied == expected_applied == (distance >= 0) and moved == expected
                if not applied:
                    totals["rejected_wrapped_targets"] += 1
                    continue
                decoded, = disassembler.disasm(moved[prefix:], translated + prefix)
                assert decoded.mnemonic == "movsxd" and decoded.operands[1].mem.disp == translated + target - (original + anchor)
                totals.update(runtime_fixups=1, negative_displacements=decoded.operands[1].mem.disp < 0)
                digest.update(moved)
            witnesses.setdefault(f"{names[0]}_{anchor}_{distance < 0}_{annotation}",
                                 dict(registers=names, anchor_rva=anchor, target_offset=target, initial_displacement=value,
                                      fixups=records, diagnostics=log))
    return dict(totals=dict(totals), witnesses=witnesses, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["pic-table-emission.json", "icp-jump-annotations.json"],
                  fixtures=["native load encoding with a relocated table minus source-base expression",
                            "source and translated labels bound at supplied coordinates",
                            "typed annotation and several runtime image displacements"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
