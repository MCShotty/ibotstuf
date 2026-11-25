"""Replay Intel's construction of new CFG blocks from promotion output."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R15, UC_X86_REG_RBP, UC_X86_REG_RIP, UC_X86_REG_RSP

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_builders import VTABLE
from .audit_intel_icp_call_candidates import BUILDER, CALL_PROFILE_TAG, FUNCTION, NAME, NAME_ENTRY, NAME_TABLE
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL, VECTOR_CODE
from .audit_intel_icp_profile_attachment import FIRST, OWNER, SP, ProfileAttachmentProbe
from .audit_intel_icp_target_vector import TAIL_CALL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, DESCRIPTORS, READ_ONLY, map_ranges


MATERIALIZE, EXIT = 0x358EE8, 0x359250
RANGES = {
    "build_new_blocks": (MATERIALIZE, EXIT),
    "is_call_or_tail_call": (0x39A130, 0x39A175),
    "is_native_call": (0x2DB6B0, 0x2DB6CB),
    "has_tail_call_annotation": (0x30E470, 0x30E537),
    "is_pseudo_instruction": (0x39A110, 0x39A12B),
    "account_for_pseudo_instruction": (0x2C5D20, 0x2C5D5D),
    "remove_annotation_operand": (0x310FA0, 0x311036),
    "find_or_insert_block_symbol": (0x292AD0, 0x292BAD),
    "lookup_block_symbol": (0x27F030, 0x27F120),
    "copy_grown_block_vector": (0x2AF820, 0x2AF9E4),
    "free_unused_block": (0x352A50, 0x352AE2),
    **{name: VECTOR_CODE[name] for name in (
        "copy_and_destroy_operand_storage", "append_copied_instruction",
    )},
    "move_instruction_storage": (0x1385B0, 0x13893B),
    "move_instruction_range": (0x11CE90, 0x11D0FF),
    "release_instruction_range": (0x11B4A0, 0x11B63F),
}
METHODS = ((VTABLE, 0x68, 0x39A110), (VTABLE, 0xE0, 0x39A130), (ANALYSIS_VTABLE, 0x38, 0x2DB6B0))
DATA = 0x4A00000
MC_INFO, MC_ANALYSIS, BUILDER_ROWS, BUILDER_VECTOR, BLOCK_VECTOR, SYMBOL_MAP, INSTRUCTIONS, OPERANDS = (
    DATA + offset for offset in (0, 0x40, 0x100, 0x200, 0x240, 0x300, 0x600, 0x1000)
)
FRAME = SP + 0x100
PROFILE = (IMMEDIATE, (CALL_PROFILE_TAG << 56) | OWNER)
OTHER = (IMMEDIATE, (0x70 << 56) | 0x1234)
DENSE_CAPACITY = 16


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x359097], 1) == NAME
    for table, slot, expected in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + expected,)
    for site, mnemonic, operands in (
        (0x358EF2, "add", "rsi, 0x20"), (0x359073, "call", "0x292ad0"),
        (0x35907B, "mov", "dword ptr [r14 + 0x80], r15d"), (0x3590AA, "call", "qword ptr [rax + 0xe0]"),
        (0x35912F, "call", "0x310fa0"), (0x359186, "call", "0x2c5d20"),
        (0x3591C1, "call", "0x28f1e0"), (0x3591D3, "call", "0x2af3f0"), (0x359205, "call", "0x2af820"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, builder_methods=METHODS,
                synthetic_inputs=["builder blocks and labels", "source offset", "function block map",
                                  "allocation and synchronization services"])


class MaterializationProbe(ProfileAttachmentProbe):
    code_ranges = {**ProfileAttachmentProbe.code_ranges, **RANGES}
    builder_methods = METHODS

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(DATA, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        tables = tuple((table + slot, table + slot + 8) for table, slot, _ in self.builder_methods)
        map_ranges(self.machine, image, (*tables, READ_ONLY["instruction_descriptors"]), UC_PROT_READ)
        for table, slot, expected in self.builder_methods:
            self.put(table + slot, "Q", expected)
        self.put(BUILDER, "Q", VTABLE)
        self.put(BUILDER + 0x50, "QQ", MC_ANALYSIS, MC_INFO)
        self.put(MC_ANALYSIS, "QQ", ANALYSIS_VTABLE, MC_INFO)
        self.put(MC_INFO, "Q", DESCRIPTORS)
        self.put(FUNCTION + 0x2A8, "QIII", SYMBOL_MAP, 0, 0, DENSE_CAPACITY)
        self.put(FRAME + 0x10, "Q", BUILDER)
        self.put(FRAME - 0x80, "Q", FUNCTION)
        self.put(FRAME + 0xB8, "Q", BLOCK_VECTOR)
        self.put(FRAME + 0xD0, "Q", BUILDER_VECTOR)

    def put_instruction(self, number, opcode, operands):
        address = INSTRUCTIONS + 32 * number
        storage = OPERANDS + 0x100 * number
        self.put(address, "IIQQII", opcode, 0, 0x5230 + number, storage, len(operands), len(operands))
        for i, operand in enumerate(operands):
            self.put(storage + i * 16, "B7xQ", *operand)

    def read_instruction(self, address):
        opcode, flags, location, operands, count, capacity = self.get(address, "IIQQII")
        assert count <= capacity and flags == 0
        return opcode, location, tuple(self.get(operands + 16 * i, "B7xQ") for i in range(count))

    def materialize(self, specs, *, registered, source_offset, spare_capacity):
        self.reset_attachment()
        rows, _ = self.append_profile(((FIRST, 170),))
        assert len(rows) == 1
        saved_profile = bytes(self.machine.mem_read(OWNER, 0x98))
        self.put(BUILDER + 0x78, "III", 8, int(registered), 0)
        self.put(NAME_TABLE + 8 * (self.name_hash % 8), "Q", NAME_ENTRY if registered else 0)
        self.put(FUNCTION + 0x2B0, "II", 0, 0)
        self.put(SYMBOL_MAP, f"{2 * DENSE_CAPACITY}Q", *((0xFFFFFFFFFFFFF000, 0) * DENSE_CAPACITY))
        labels, ranges = [], []
        number = 0
        for index, instructions in enumerate(specs):
            label, begin = 0x4B00000 + 0x100 * index, INSTRUCTIONS + 32 * number
            for opcode, operands, _, _ in instructions:
                self.put_instruction(number, opcode, operands)
                number += 1
            end = INSTRUCTIONS + 32 * number
            self.put(BUILDER_ROWS + 32 * index, "4Q", label, begin, end, end)
            labels.append(label)
            ranges.append((begin, end))
        builder_end = BUILDER_ROWS + len(specs) * 32
        self.put(BUILDER_VECTOR, "3Q", BUILDER_ROWS, builder_end, builder_end)
        capacity = len(specs) if spare_capacity else 0
        storage = self.reserve(8 * capacity) if capacity else 0
        self.put(BLOCK_VECTOR, "3Q", storage, storage, storage + 8 * capacity)
        self.put(SP + 0x28, "I", source_offset)
        for register, value in ((UC_X86_REG_RSP, SP), (UC_X86_REG_RBP, FRAME), (UC_X86_REG_R15, source_offset)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(MATERIALIZE, EXIT, count=200_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == EXIT and not self.locked
        assert bytes(self.machine.mem_read(OWNER, 0x98)) == saved_profile
        assert self.get(FUNCTION + 0x2B0, "I") == (len(specs) - 1,)
        begin, end, limit = self.get(BLOCK_VECTOR, "3Q")
        assert begin <= end <= limit and end - begin == 8 * (len(specs) - 1)
        blocks = self.get(begin, f"{len(specs) - 1}Q") if end != begin else ()
        mapping = {key: value for key, value in (
            self.get(SYMBOL_MAP + i * 16, "2Q") for i in range(DENSE_CAPACITY)
        ) if key != 0xFFFFFFFFFFFFF000}
        assert mapping == dict(zip(labels[1:], blocks))
        source = ranges[0][0]
        for i, (opcode, operands, _, _) in enumerate(specs[0]):
            assert self.read_instruction(source + 32 * i) == (opcode, 0x5230 + i, operands)
        removed = 0
        for pointer, label, (start, stop), instructions in zip(blocks, labels[1:], ranges[1:], specs[1:]):
            assert self.get(pointer + 0x68, "2Q") == (FUNCTION, label)
            assert self.get(pointer + 0x80, "I") == (source_offset,)
            assert self.get(pointer + 0x98, "Q") == (UNKNOWN_COUNT,)
            assert self.get(pointer + 0xA8, "I") == (sum(pseudo for _, _, _, pseudo in instructions),)
            copy, finish = self.get(pointer, "2Q")
            assert finish - copy == stop - start
            for i, (opcode, operands, call, _) in enumerate(instructions):
                if call and registered and PROFILE in operands:
                    operands = tuple(operand for operand in operands if operand != PROFILE)
                    removed += 1
                old = start + 32 * i
                expected = (opcode, 0x5230 + (old - INSTRUCTIONS) // 32, operands)
                assert self.read_instruction(old) == self.read_instruction(copy + 32 * i) == expected
        return len(blocks), removed


def compare(image):
    probe = MaterializationProbe(image)
    marked = ((MARKER, 0), PROFILE, OTHER)
    direct = (0x454, ((SYMBOL, 0x4710000), *marked), True, False)
    indirect = (0x455, ((REGISTER, 0x33), *marked), True, False)
    tail = (0x797, ((SYMBOL, 0x4710000), (MARKER, 0), PROFILE, (IMMEDIATE, TAIL_CALL | 1), OTHER), True, False)
    jump = (0x7A7, ((REGISTER, 0x33), *marked), False, False)
    cfi = (3, ((IMMEDIATE, 8),), False, True)
    profile_only = (0x455, ((REGISTER, 0x33), (MARKER, 0), PROFILE), True, False)
    other_only = (0x455, ((REGISTER, 0x33), (MARKER, 0), OTHER), True, False)
    cases = (
        ((direct,),),
        ((indirect,), (direct,), (indirect,), ()),
        ((direct,), (tail, cfi, profile_only), (other_only, jump, cfi, indirect)),
        ((indirect,), (), (cfi, cfi, direct, tail, jump, profile_only, direct), (tail,)),
    )
    totals = dict(cases=0, blocks=0, annotations_removed=0)
    for specs, registered, source_offset, spare_capacity in product(cases, (False, True), (0, 0xABC0), (False, True)):
        blocks, removed = probe.materialize(specs, registered=registered, source_offset=source_offset,
                                            spare_capacity=spare_capacity)
        totals["cases"] += 1
        totals["blocks"] += blocks
        totals["annotations_removed"] += removed
    return totals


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
