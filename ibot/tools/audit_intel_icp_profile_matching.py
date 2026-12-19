"""Replay branch-record lookup and profile attachment from decoded x86 instructions."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.promotion import CallProfileEntry
from .audit_intel_icp_block_materialization import METHODS, MaterializationProbe, OTHER
from .audit_intel_icp_builders import VTABLE
from .audit_intel_icp_call_candidates import BLOCK, BUILDER, CALL_PROFILE_TAG, FUNCTION, OPERANDS, SOURCE
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import CONTROLLER, FIRST, FRAME, NEXT, OWNER, SECOND, SP, UNKNOWN, expected_profile
from .audit_intel_icp_target_vector import TAIL_CALL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, CODE, TABLES


MATCH, NEXT_BLOCK = 0x1707A7, 0x170770
COUNT_NAMES = {0x1ED2745: (0x74, b"Count"), 0x1ED272D: (0x75, b"CTCTakenCount"), 0x1ED273B: (0x76, b"CTCMispredCount")}
JUMP_TABLE = TABLES["memory_operand_dispatch"]
RANGES = {
    "match_profile_for_instruction": (MATCH, 0x170902),
    "write_direct_and_conditional_tail_counts": (0x170983, 0x170B3B),
    "get_block_parent_state": (0x2C5C40, 0x2C5C5B),
    "read_original_instruction_offset": (0x30EBC0, 0x30EC2B),
    "read_conditional_tail_marker": (0x30E990, 0x30EA2A),
    "is_indirect_jump": (0x39A0E0, 0x39A0EB),
    "descriptor_is_indirect_jump": (0x2DB690, 0x2DB6AB),
    "is_indirect_call": (0x39E180, 0x39E1D4),
    "store_count_annotation": (0x172EF0, 0x173082),
    **{name: CODE[name] for name in ("memory_operand", "operand_bias", "encoding_operand_bias")},
}
NEW_METHODS = (
    (VTABLE, 0x40, 0x39A0E0), (VTABLE, 0xD8, 0x39E180), (VTABLE, 0x4D0, 0x39F1B0),
    (ANALYSIS_VTABLE, 0x30, 0x2DB690),
)
DATA = 0x4C00000
PROFILE_MAP, BRANCH_TREE, ROWS = (DATA + offset for offset in (0, 0x100, 0x800))
FUNCTION_ADDRESS = 0x140010000
HARDWARE = ((FIRST, 170), (SECOND, 65), (UNKNOWN, 13))
DIRECT = ((SYMBOL, 0x4700000),)
REGISTER_TARGET = ((REGISTER, 0x33),)
MEMORY_TARGET = ((REGISTER, 0x33), (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, 0), (REGISTER, 0))
TRANSFERS = (
    (0x455, REGISTER_TARGET, None, "indirect"), (0x452, MEMORY_TARGET, None, "indirect"),
    (0x7A7, REGISTER_TARGET, None, "indirect"), (0x454, DIRECT, None, "direct"),
    (0x797, (*DIRECT, (IMMEDIATE, 4)), TAIL_CALL | 1, "direct"),
    (0x797, (*DIRECT, (IMMEDIATE, 4)), (5 << 56) | 0x1234, "conditional"),
    (0x797, (*DIRECT, (IMMEDIATE, 4)), None, "ignored"),
    (0x9F1, ((REGISTER, 0x36), (REGISTER, 0x33)), None, "ignored"),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for table, slot, target in NEW_METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    for site, mnemonic, operands in (
        (0x1707AE, "call", "0x2c5c40"), (0x170832, "call", "0x30ebc0"),
        (0x170839, "add", "rdi, qword ptr [rbp - 0x38]"), (0x1708D2, "cmp", "qword ptr [rcx + 0x20], rdi"),
        (0x1708F1, "mov", "rax, qword ptr [rax + 0x78]"), (0x1708FC, "je", "0x1707a0"),
        (0x170994, "call", "0x30e990"), (0x170A4A, "call", "0x172ef0"),
        (0x170A72, "call", "0x172ef0"), (0x170B1A, "call", "0x172ef0"),
        (0x172FF4, "add", "qword ptr [r14], rax"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    for site in (0x170A43, 0x170A6B, 0x170B13):
        target = rip_target(instructions[site], 1)
        assert image.get_string_at_rva(target) == COUNT_NAMES[target][1]
    table_hash = hashlib.sha256(read_rva(image, JUMP_TABLE[0], JUMP_TABLE[1] - JUMP_TABLE[0])).hexdigest()
    return dict(ranges=ranges, decoder_table_sha256=table_hash, builder_methods=NEW_METHODS,
                synthetic_inputs=["decoded instructions and block state", "hardware branch records and function maps",
                                  "annotation names, prepared arena, and runtime services"])


class ProfileMatchProbe(MaterializationProbe):
    code_ranges = {**MaterializationProbe.code_ranges, **RANGES, "memory_dispatch_data": JUMP_TABLE}
    builder_methods = (*METHODS, *NEW_METHODS)

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(DATA, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.hook_add(UC_HOOK_CODE, self.finish_block, begin=NEXT_BLOCK, end=NEXT_BLOCK)
        self.put(CONTROLLER + 0x98, "Q", PROFILE_MAP)
        self.put(PROFILE_MAP + 0x10, "Q", BRANCH_TREE)
        self.put(FUNCTION + 0x2B, "B", 2)

    def finish_block(self, uc, address, size, data):
        uc.emu_stop()

    def intern_name(self, uc, address, size, data):
        pointer, length = self.get(uc.reg_read(UC_X86_REG_RDX), "QQ")
        if pointer in COUNT_NAMES:
            tag, name = COUNT_NAMES[pointer]
            assert uc.reg_read(UC_X86_REG_RCX) == BUILDER and length == len(name)
            uc.reg_write(UC_X86_REG_RAX, tag)
        else:
            super().intern_name(uc, address, size, data)

    def seed_records(self, addresses):
        values = put_address_tree(self, BRANCH_TREE, ((key, 0) for key, _ in addresses), stride=0x90)
        for i, (key, records) in enumerate(addresses):
            record = values[key] - 0x28
            source, counts = ROWS + 0x100 * i, ROWS + 0x100 * i + 0x80
            self.put(record + 0x30, "2Q", source, source + 8 * len(records))
            self.put(record + 0x48, "2Q", counts, counts + 8 * len(records))
            self.put(record + 0x78, "Q", len(records))
            for j, (target, count) in enumerate(records):
                self.put(source + j * 8, "Q", target)
                self.put(counts + j * 8, "Q", count)

    def attach(self, transfer, offset, records, *, index=0):
        self.reset_attachment()
        self.seed_records(records)
        return self.match(transfer, offset, index=index)

    def match(self, transfer, offset, *, index=0):
        opcode, operands, tail, _ = transfer
        initial = (*operands, (MARKER, 0), OTHER)
        if offset is not None:
            initial += ((IMMEDIATE, (6 << 56) | offset),)
        if tail is not None:
            initial += ((IMMEDIATE, tail),)
        self.put(SOURCE, "IIQQII", opcode, 0, 0x8298, OPERANDS, len(initial), 12)
        for i, operand in enumerate(initial):
            self.put(OPERANDS + i * 16, "B7xQ", *operand)
        self.put(BLOCK, "2Q", SOURCE, SOURCE + 32)
        self.put(FRAME - 0x40, "2Q", BLOCK, FUNCTION_ADDRESS)
        self.put(FRAME + 0xB4, "I", index)
        self.machine.reg_write(UC_X86_REG_RSP, SP)
        self.machine.reg_write(UC_X86_REG_RBP, FRAME)
        self.machine.emu_start(MATCH, NEXT, count=150_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == (NEXT_BLOCK if index else NEXT)
        assert not self.locked
        _, _, actual = self.read_instruction(SOURCE)
        assert actual[:len(initial)] == initial
        added = {}
        for kind, tagged in actual[len(initial):]:
            assert kind == IMMEDIATE
            tag, owner = tagged >> 56, tagged & 0x00FFFFFFFFFFFFFF
            assert tag not in added
            if tag == CALL_PROFILE_TAG:
                assert owner == OWNER
                begin, count = self.get(owner + 8, "QI")
                added[tag] = tuple(CallProfileEntry(*self.get(begin + 32 * i, "4Q")) for i in range(count))
            else:
                added[tag] = self.get(owner + 8, "Q")[0]
        return added


def compare(image):
    probe = ProfileMatchProbe(image)
    totals = dict(instructions=0, matched_indirect=0, matched_direct=0, matched_conditional=0, past_block=0)
    for transfer, offset, matches in product(TRANSFERS, (None, 0, 0x80, 0x100000090), ("none", "adjacent", "empty", "exact")):
        pc = FUNCTION_ADDRESS + ((offset or 0) & 0xFFFFFFFF)
        records = () if matches == "none" else ((pc - 1, ((FIRST, 2),)), (pc + 1, ((SECOND, 3),)))
        if matches in ("empty", "exact"):
            records += ((pc, HARDWARE if matches == "exact" else ()),)
        route = transfer[3]
        actual = probe.attach(transfer, offset, records)
        expected = {}
        if matches == "exact" and route != "ignored":
            count = sum(word for _, word in HARDWARE) & UNKNOWN_COUNT
            expected = {"indirect": {CALL_PROFILE_TAG: expected_profile(HARDWARE)}, "direct": {0x74: count},
                        "conditional": {0x75: count, 0x76: 0}}[route]
            totals[f"matched_{route}"] += 1
        assert actual == expected, (transfer, offset, matches, actual, expected)
        totals["instructions"] += 1
    for transfer in TRANSFERS:
        assert probe.attach(transfer, None, ((FUNCTION_ADDRESS, HARDWARE),), index=1) == {}
        totals["past_block"] += 1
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
