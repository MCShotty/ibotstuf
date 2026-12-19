"""Replay Intel's promotion rewrite from source instructions to the generated blocks."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE

from .audit_intel_icp_block_materialization import (
    BLOCK_VECTOR, BUILDER_ROWS, BUILDER_VECTOR, DENSE_CAPACITY, SYMBOL_MAP, MaterializationProbe,
)
from .audit_intel_icp_call_candidates import BLOCK, ENTRY_SP, FUNCTION, JUMP_TREE
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_target_vector import TAIL_CALL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


REWRITE = 0x358620
RANGES = {
    "rewrite_promotion_site": (REWRITE, 0x35938D),
    "read_optional_offset": (0x30EB20, 0x30EBBC),
    "write_instruction_offset": (0x30EC30, 0x30EC49),
    "has_named_annotation": (0x1425D0, 0x142616),
    "find_annotation_tag": (0x1424F0, 0x142594),
    "move_following_instructions": (0x2AF220, 0x2AF303),
    "append_instruction_range": (0x35F800, 0x35F8B3),
    "insert_instruction_range": (0x332430, 0x332658),
    "replace_instruction_range_storage": (0x3328E0, 0x332973),
    "copy_into_opened_slots": (0x3323E0, 0x332429),
    "move_range_to_new_slots": (0x2AD2C0, 0x2AD3AD),
    "reverse_instruction_range": (0x3527E0, 0x35290F),
    "swap_instruction_operands": (0x28F2B0, 0x28F462),
    "free_temporary_instructions": (0x28F5E0, 0x28F692),
}
NAMES = {0x1EE9340: b"AggressivePromotionByIndex", 0x1EE9390: b"ByTargetOrIndex"}
TABLE = 0x4D00000
REMOVALS = TABLE + 0x200
TABLE_ADDRESS = 0x140029000
SOURCE_OFFSET = 0xA512
MOV = (0x9F1, ((REGISTER, 0x36), (REGISTER, 0x33)))
CFI = (3, ((IMMEDIATE, 1),))
DIRECT = (0x454, ((SYMBOL, 0x4900010),))
CALL = (0x455, ((REGISTER, 0x33),))
JUMP = (0x7A7, ((REGISTER, 0x33),))
GUARD = (0x797, ((SYMBOL, 0x4900020), (IMMEDIATE, 4)))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site in (0x35876A, 0x3587A1):
        target = rip_target(instructions[site], 1)
        assert image.get_string_at_rva(target) == NAMES[target]
    for site, mnemonic, operands in (
        (0x3586C5, "call", "0x30eb20"), (0x35870B, "call", "0x30ec30"), (0x358C14, "test", "rsi, rsi"),
        (0x358CBC, "add", "qword ptr [r12 + 8], -0x20"), (0x358CDF, "call", "0x3527e0"),
        (0x358D57, "mov", "r15d, dword ptr [r12 + 0x80]"), (0x358DD2, "call", "0x2af220"),
        (0x358E1F, "je", "0x358ebe"), (0x358EB7, "call", "0x332430"),
        (0x358EE3, "call", "0x35f800"), (0x359250, "cmp", "byte ptr [rbp + 0xc0], 0"),
        (0x359271, "mov", "rcx, qword ptr [rcx - 8]"), (0x359275, "call", "0x35f800"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, synthetic_inputs=["source instruction stream", "labeled builder output", "jump-table registry",
                                                "runtime allocation and synchronization"])


class RewriteProbe(MaterializationProbe):
    code_ranges = {**MaterializationProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, ((address, address + len(name) + 1) for address, name in NAMES.items()), UC_PROT_READ)
        self.machine.mem_map(TABLE, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(TABLE + 0x70, "Q", 8)
        self.put(TABLE + 0x88, "2Q", TABLE + 0x100, TABLE + 0x110)

    def seed_instructions(self, specs, location, *, spare=0):
        count = len(specs)
        begin = self.reserve(32 * (count + spare)) if count or spare else 0
        for i, (opcode, operands) in enumerate(specs):
            extra = len(operands) + 4
            storage = self.reserve(16 * extra)
            self.put(begin + 32 * i, "IIQQII", opcode, 0, location + i, storage, len(operands), extra)
            for j, operand in enumerate(operands):
                self.put(storage + 16 * j, "B7xQ", *operand)
        return begin, begin + 32 * count, begin + 32 * (count + spare)

    def read_block(self, block, offset):
        begin, end, limit = self.get(block, "3Q")
        rows = tuple(self.read_instruction(address) for address in range(begin, end, 32))
        assert begin <= end <= limit
        assert self.get(block + 0x80, "I") == (offset,)
        assert self.get(block + 0xA8, "I") == (sum(opcode == CFI[0] for opcode, _, _ in rows),)
        return rows

    def rewrite(self, mode, prefix, suffix, offset, spare, removals=(), *, transfer=None, generated=None):
        self.reset_attachment()
        self.put(FUNCTION + 0x2B0, "II", 0, 0)
        self.put(SYMBOL_MAP, f"{2 * DENSE_CAPACITY}Q", *((0xFFFFFFFFFFFFF000, 0) * DENSE_CAPACITY))
        put_address_tree(self, JUMP_TREE, ((TABLE_ADDRESS, TABLE),) if mode == "table" else ())
        annotations = []
        if mode == "table":
            annotations.append((IMMEDIATE, (3 << 56) | TABLE_ADDRESS))
        if mode == "tail":
            annotations.append((IMMEDIATE, TAIL_CALL | 1))
        if offset is not None:
            annotations.append((IMMEDIATE, (6 << 56) | offset))
        opcode, operands = transfer if transfer is not None else (CALL if mode == "call" else JUMP)
        if annotations:
            operands = (*operands, (MARKER, 0), *annotations)
        source = (*prefix, (opcode, operands), *suffix)
        begin, end, limit = self.seed_instructions(source, 0x100, spare=spare)
        self.put(BLOCK, "3Q", begin, end, limit)
        self.put(BLOCK + 0x80, "I", SOURCE_OFFSET)
        self.put(BLOCK + 0xA8, "I", sum(inst == CFI for inst in source))
        branch = begin + 32 * len(prefix)
        if generated is None:
            body = ((MOV, GUARD), (DIRECT,), (CALL if mode == "call" else JUMP,))
            if mode == "call":
                body += ((),)
            generated = tuple((0x4B00000 + 0x100 * i, rows) for i, rows in enumerate(body))
        else:
            body = tuple(rows for _, rows in generated)
        for i, (label, instructions) in enumerate(generated):
            self.put(BUILDER_ROWS + i * 32, "4Q", label, *self.seed_instructions(instructions, 0x900 + 0x10 * i))
        builder_end = BUILDER_ROWS + 32 * len(body)
        self.put(BUILDER_VECTOR, "3Q", BUILDER_ROWS, builder_end, builder_end)
        self.put(ENTRY_SP + 0x28, "3Q", BUILDER_VECTOR, REMOVALS, 0)
        removed_pointers = tuple(begin + 32 * i for i in removals)
        start = REMOVALS + 0x20
        finish = start + 8 * len(removed_pointers)
        self.put(REMOVALS, "3Q", start, finish, finish)
        self.put(start, f"{len(removed_pointers)}Q", *removed_pointers)
        assert self.invoke(REWRITE, 0, BLOCK_VECTOR, BLOCK, branch) == BLOCK_VECTOR
        assert not self.locked
        pointers, end, limit = self.get(BLOCK_VECTOR, "3Q")
        assert pointers <= end <= limit and end - pointers == 8 * (len(body) - 1)
        blocks = self.get(pointers, f"{len(body) - 1}Q")
        emitted = tuple(self.read_block(block, SOURCE_OFFSET if offset is None else offset) for block in blocks)
        return self.read_block(BLOCK, SOURCE_OFFSET), emitted, body


def located(instructions, start):
    return tuple((opcode, start + i, operands) for i, (opcode, operands) in enumerate(instructions))


def with_offset(instructions, offset):
    if offset is None:
        return instructions
    rows = []
    for opcode, operands in instructions:
        if (MARKER, 0) not in operands:
            operands = (*operands, (MARKER, 0))
        rows.append((opcode, (*operands, (IMMEDIATE, (6 << 56) | offset))))
    return tuple(rows)


def compare(image):
    probe = RewriteProbe(image)
    counts = dict(calls=0, tails=0, jump_tables=0, moved_suffix_instructions=0, preserved_tail_pseudos=0,
                  explicit_removal_cases=0)
    profiles = (
        ("call", ()), ("call", (MOV,)), ("call", (MOV, CFI, MOV, CFI)),
        ("tail", ()), ("tail", (CFI,)), ("tail", (CFI, CFI, CFI)), ("table", ()),
    )
    for (mode, suffix), prefix, offset, spare in product(profiles, ((), (MOV, CFI)), (None, 0, 0xACC1), (0, 8)):
        actual_source, blocks, body = probe.rewrite(mode, prefix, suffix, offset, spare)
        expected = [located(with_offset(row, offset), 0x900 + 0x10 * i) for i, row in enumerate(body)]
        suffix_rows = located(suffix, 0x101 + len(prefix))
        expected_source = located(prefix, 0x100) + expected[0]
        if mode == "call":
            expected[-1] += suffix_rows
            counts["moved_suffix_instructions"] += len(suffix)
        elif mode == "tail":
            expected_source += suffix_rows
            counts["preserved_tail_pseudos"] += len(suffix)
        assert actual_source == expected_source, (mode, suffix, actual_source, expected_source)
        assert blocks == tuple(expected[1:]), (mode, offset, blocks, expected[1:])
        counts[{"call": "calls", "tail": "tails", "table": "jump_tables"}[mode]] += 1
    prefix = (MOV, CFI, MOV)
    for mode, removals in product(("call", "tail", "table"), ((1,), (0, 3), (0, 1, 3))):
        actual_source, blocks, body = probe.rewrite(mode, prefix, (), 0x3B, 8, removals)
        kept = tuple(row for i, row in enumerate(located(prefix, 0x100)) if i not in removals)
        expected = tuple(located(with_offset(row, 0x3B), 0x900 + 0x10 * i) for i, row in enumerate(body))
        assert actual_source == kept + expected[0], (mode, removals, actual_source)
        assert blocks == expected[1:]
        counts["explicit_removal_cases"] += 1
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
