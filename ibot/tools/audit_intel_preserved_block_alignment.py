"""Replay Intel's preserved alignment at both original block creation sites."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R12, UC_X86_REG_R15, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.alignment import AlignmentOptions, FunctionAlignmentOptions
from .audit_intel_alignment_pipeline import AlignmentPipelineProbe, compare_byte_writer, compare_fragment_writer
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_inline_multiblock import InlineMultiblockProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_profile_branch_cleanup import INT3, TERMINAL_TRAP, RANGES as CLASSIFIERS
from .audit_intel_split_fragment_emission import ALIGN_SECONDARY, FragmentEmissionProbe
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, VTABLE, map_ranges


EXISTING_LABEL, EXISTING_DONE = 0x2A4A81, 0x2A4AB4
NEW_LABEL, NEW_DONE = 0x2A4D1E, 0x2A4D53
PREVIOUS, CLASSIFIED = 0x2A4D8C, 0x2A4DC8
BLOCK, CONSTRUCT = 0x2985B0, 0x29CA60
RANGES = {
    "create_block_using_existing_label": (EXISTING_LABEL, EXISTING_DONE),
    "create_block_using_new_label": (NEW_LABEL, NEW_DONE),
    "remember_previous_terminator_and_nop": (PREVIOUS, CLASSIFIED),
    "append_original_offset_block": (BLOCK, 0x2986C0),
    "construct_block_and_register_its_label": (CONSTRUCT, 0x29CBE9),
    "is_nop": (0x39BA10, 0x39BA17),
    "classify_x86_nop": (0x308C50, 0x308C74),
    **{name: CLASSIFIERS[name] for name in ("is_control_flow_terminator", "test_terminator_descriptor")},
}
METHODS = ((VTABLE, 0xF0, 0x30E2F0), (VTABLE, 0xF8, 0x39BA10), (ANALYSIS_VTABLE, 0x48, 0x2DB6F0))
OPCODES = ("MOV64rr", "NOOP", "NOOPW", "JCC_1", "JMP_1", "CALL64pcrel32", "RET64", "HLT", "INT3", "TRAP")


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site in (0x2A4A86, 0x2A4D23):
        assert rip_target(instructions[site], 0) == ALIGN_SECONDARY
    for site, mnemonic, operands in (
        (EXISTING_LABEL, "call", hex(BLOCK)), (NEW_LABEL, "call", hex(BLOCK)),
        (0x2A4A92, "test", "r15b, r15b"), (0x2A4D2F, "cmp", "byte ptr [rsp + 0x30], 0"),
        (0x2A4AA1, "and", "ecx, eax"), (0x2A4D40, "and", "ecx, eax"),
        (0x2A4AAB, "cmova", "ecx, eax"), (0x2A4D4A, "cmova", "ecx, eax"),
        (0x2A4DA5, "movzx", "r15d, al"), (0x2A4DC4, "mov", "byte ptr [rsp + 0x30], al"),
        (0x29864C, "mov", "dword ptr [rdi + 0x80], esi"), (0x29CB57, "mov", "qword ptr [rbx + 0x90], 1"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    for table, slot, target in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    return dict(ranges=ranges, components=["profile-branch-cleanup.json", "alignment-pipeline.json", "block-alignment.json"],
                synthetic_inputs=["previous decoded instruction and original block offset", "labels, local context and allocation"])


class PreservedBlockProbe(InlineMultiblockProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x308C74, 0x308C90),), UC_PROT_READ, reuse_pages=True)
        for page in {ALIGN_SECONDARY & -0x1000, TERMINAL_TRAP & -0x1000}:
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for table, slot, target in METHODS:
            self.put(table + slot, "Q", target)
        assert self.opcodes["INT3"] == INT3

    def classify(self, opcode, terminal_trap):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.context, previous = self.reserve(0x480), self.reserve(0x48)
        self.put(self.context + 0x3E8, "Q", BUILDER)
        self.put_instruction(previous + 0x28, 0, self.opcodes[opcode], 0, 0, ())
        self.put(TERMINAL_TRAP, "B", terminal_trap)
        stack = self.stack_pointer - 8
        self.put(stack + 0x48, "Q", 0)
        for register, value in ((UC_X86_REG_RSP, stack), (UC_X86_REG_RBX, previous),
                                (UC_X86_REG_R12, self.context + 0x3E8)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(PREVIOUS, CLASSIFIED, count=512)
        assert self.machine.reg_read(UC_X86_REG_RIP) == CLASSIFIED
        return bool(self.machine.reg_read(UC_X86_REG_R15) & 0xFF), bool(self.get(stack + 0x30, "B")[0])

    def create(self, new_label, offset, preserve):
        caller = self.make_caller()
        seed, label, indexes = self.reserve(0x28), self.reserve(0x28), self.reserve(0x40)
        self.setup_function(caller, (seed,), 100, 1.0)
        self.put(caller + 0x420, "QII", indexes, 0, 4)
        self.put(ALIGN_SECONDARY, "B", preserve)
        for register, value in ((UC_X86_REG_RCX, caller), (UC_X86_REG_RDX, offset), (UC_X86_REG_R8, label)):
            self.machine.reg_write(register, value)
        start, stop = (NEW_LABEL, NEW_DONE) if new_label else (EXISTING_LABEL, EXISTING_DONE)
        self.machine.emu_start(start, stop, count=18_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == stop
        block = self.pointer_vector(caller + 0x3E0)[-1]
        assert self.get(block + 0x70, "Q") == (label,) and self.get(block + 0x80, "I") == (offset,)
        assert self.get(caller + 0x428, "I") == (1,) and self.get(indexes, "2Q") == (offset, block)
        return self.get(block + 0x90, "2I")


def compare(image):
    probe, callback = PreservedBlockProbe(image), AlignmentPipelineProbe(image)
    fragment_writer, byte_writer = FragmentEmissionProbe(image), BlockAlignmentProbe(image)
    totals, retained = Counter(), set()
    digest = hashlib.sha256()
    offsets = (0, 1, 2, 3, 4, 8, 16, 32, 64, 0x1234, 0x80000000, 0xFFFFFFF0, 0xFFFFFFFF)
    for opcode, trap, new, preserve, offset in product(OPCODES, (False, True), (False, True), (False, True), offsets):
        terminator, nop = probe.classify(opcode, trap)
        assert terminator == (opcode in ("JCC_1", "JMP_1", "RET64", "HLT") or (opcode == "TRAP" and trap))
        assert nop == (opcode in ("NOOP", "NOOPW"))
        choose = preserve and (nop if new else terminator)
        boundary = min(offset & -offset, 32) if choose else 1
        actual = probe.create(new, offset, preserve)
        assert actual == (boundary, 0)
        totals.update(cases=1, preserved=choose, existing_labels=not new, new_labels=new)
        digest.update(struct.pack("<2I5?2I", probe.opcodes[opcode], offset, trap, new, preserve, terminator, nop, *actual))
        if choose:
            retained.add(actual)
    for prior, prefix in product(sorted(retained), ("m", "nw", "wam")):
        inputs = ((1001, prefix, None), (2000, "r", None))
        _, preserved, counter = callback.align(inputs, (0, 0), (100, 1.0, True), AlignmentOptions(),
                                               FunctionAlignmentOptions(), True, True, False, prior)
        assert preserved == (prior, prior) and counter == 19
        layout = tuple((*record, row[1]) for record, row in zip(preserved, inputs, strict=True))
        fragment_pad, _ = compare_fragment_writer(fragment_writer, layout, (0, 0), True, True)
        writer_pad, _ = compare_byte_writer(byte_writer, layout)
        assert fragment_pad == writer_pad
        totals.update(writer_cases=1, padding_bytes=writer_pad)
    return dict(totals=dict(totals), retained_alignments=sorted(retained), result_sha256=digest.hexdigest())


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
