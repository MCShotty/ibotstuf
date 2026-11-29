"""Run the original post-profile finalizer with all three workers connected."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX

from ..reference.profile_records import U64_MAX
from .audit_intel_icp_call_candidates import RANGES as ANNOTATION_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_profile_block_count_repair import COUNT_NAME, COUNT_TAG, FIX_BLOCK_COUNTS, INFER_FALL_THROUGHS
from .audit_intel_profile_branch_cleanup import BranchCleanupProbe, RET, TERMINAL_TRAP
from .audit_intel_profile_conditional_tail import MIS_NAME
from .audit_intel_profile_conditional_tail_layout import ConditionalTailLayoutProbe
from .audit_intel_profile_count_initialization import ENTRY_FLOOR
from .audit_intel_profile_fall_through import CTC_NAME, CTC_TAG
from .audit_intel_profile_nop_flow import MOV
from .audit_intel_profile_offset_cleanup import ENABLE_BAT, ENTRY, INSTRUMENT, KEEP_OFFSET, PHASES
from .audit_intel_x86_shortening import map_ranges


RANGES = {
    "dispatch_profile_finalizer_workers_and_strip_offsets": (ENTRY, 0x2A587B),
    "clear_temporary_pairs": (0x2964F0, 0x296663),
    "compute_final_block_and_jump_table_profile": (0x578180, 0x578AE3),
    "read_jump_table_address_annotation": ANNOTATION_RANGES["jump_table_address_annotation"],
}


class FinalizerProbe(ConditionalTailLayoutProbe, BranchCleanupProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((COUNT_NAME, COUNT_NAME + 6),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(KEEP_OFFSET & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(INFER_FALL_THROUGHS & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.hook_del(self.finish_hook)
        for address in PHASES:
            self.machine.hook_add(UC_HOOK_CODE, self.note_phase, begin=address, end=address)

    def note_phase(self, vm, address, size, data):
        assert vm.reg_read(UC_X86_REG_RCX) == self.function
        self.phases.append(address)

    def insert_move(self, block, offset, code):
        begin = self.reserve(64 if code else 32)
        operands = ((REGISTER, 0x33), (REGISTER, 0x36), (MARKER, 0), (IMMEDIATE, (6 << 56) | offset))
        storage = self.reserve(16 * len(operands))
        self.put(begin, "IIQQII", MOV, 0, 0, storage, len(operands), len(operands))
        for index, operand in enumerate(operands):
            self.put(storage + 16 * index, "B7xQ", *operand)
        if code:
            self.machine.mem_write(begin + 32, bytes(self.machine.mem_read(code, 32)))
        end = begin + (64 if code else 32)
        self.put(block, "3Q", begin, end, end)

    def graph(self, quality, function_count, taken, fallthrough, keep):
        function = self.setup_tail_fixture(quality, function_count)
        self.function, self.phases = function, []
        self.seed_methods()
        self.seed_annotation_names(((CTC_NAME, b"CTCTakenCount", CTC_TAG), (MIS_NAME, b"CTCMispredCount", 0x76),
                                    (COUNT_NAME, b"Count", COUNT_TAG)))
        self.put(function + 0xF8, "B", 1)
        self.put(function + 0x1C0, "B", 1)
        self.put(function + 0x2D0, "QII", function + 0x2E0, 0, 2)
        for address, value in ((KEEP_OFFSET, keep), (ENABLE_BAT, 0), (INSTRUMENT, 0), (ENTRY_FLOOR, 0),
                               (FIX_BLOCK_COUNTS, 1), (INFER_FALL_THROUGHS, 0), (TERMINAL_TRAP, 1)):
            self.put(address, "B", value)
        blocks = tuple(self.reserve(0xD0) for _ in range(3))
        owned, layout, fragments, fragment = (self.reserve(length) for length in (32, 32, 8, 0x20))
        self.put(owned, "3Q", *blocks)
        self.put(layout, "3Q", *blocks)
        self.put(function + 0x3E0, "QII", owned, 3, 4)
        self.put(function + 0x400, "QIIQII", fragments, 1, 1, layout, 3, 4)
        self.put(fragments, "Q", fragment)
        self.put(fragment, "QIII", function + 0x400, 0, 0, 3)
        for index, block in enumerate(blocks):
            self.put(block + 0x68, "Q", function)
            self.put(block + 0x80, "I", 16 * index)
            self.put(block + 0x98, "Q", 31 + index)
            self.put(block + 0xA0, "3I", index, index, 41 + index)
        src = self.seed_source(blocks[0], 0x5400100, "conditional_tail", 0x12, taken, 7, False)
        branch = self.seed_source(blocks[1], 0x5400200, "branch", 0x21, None, None, False)
        for index, code in enumerate((src, branch, 0)):
            self.insert_move(blocks[index], (0x10, 0x20, 0x30)[index], code)
        successors, profiles = self.reserve(16), self.reserve(32)
        self.put(blocks[0] + 0x28, "QIIQII", successors, fallthrough, 2, profiles, fallthrough, 2)
        if fallthrough:
            self.put(successors, "Q", blocks[1])
            self.put(profiles, "2Q", 13, 9)
        self.seed_edges(blocks[1], (blocks[2],), ((63, 11),))
        self.put(blocks[1] + 0x34, "I", 1)
        self.put(blocks[1] + 0x44, "I", 1)
        for source, index in ((blocks[0], 1), (blocks[1], 2)):
            pointer = self.reserve(8)
            self.put(pointer, "Q", source)
            self.put(blocks[index] + 0x18, "QII", pointer, int(index == 2 or fallthrough), 1)
        self.call(ENTRY, function)
        assert self.phases == list(PHASES) and not self.locked
        _, final_blocks = self.read_vector(function, 0x3E0)
        _, final_layout = self.read_vector(function, 0x410)
        assert final_blocks == final_layout and final_blocks[:3] == blocks and len(final_blocks) == 4
        instructions, edges, counts = [], [], []
        for block in final_blocks:
            begin, end = self.get(block, "2Q")
            rows = [self.normalized(address) for address in range(begin, end, 32)]
            instructions.append({
                "opcodes": [opcode for opcode, _ in rows],
                "offsets": [next((value & 0xFFFFFFFF for kind, value in operands if kind == IMMEDIATE and value >> 56 == 6), None)
                            for _, operands in rows],
            })
            _, targets = self.read_vector(block, 0x28)
            profiles, n = self.get(block + 0x38, "QI")
            assert n == len(targets)
            edges.append([(final_blocks.index(target), *self.get(profiles + 16 * i, "2Q")) for i, target in enumerate(targets)])
            counts.append(self.get(block + 0x98, "Q")[0])
        if fallthrough:
            branch = self.get(blocks[0], "Q")[0] + 32
            assert self.normalized(branch)[1][0] == (SYMBOL, self.labels[0])
        tail_jump, = self.get(final_blocks[3], "Q")
        assert self.normalized(tail_jump)[1][0] == (SYMBOL, 0x5400100)
        return dict(instructions=instructions, edges=edges, block_counts=counts)


def compare(image):
    probe = FinalizerProbe(image)
    witnesses = []
    for quality, function_count, taken, fallthrough, keep in product(
        (0x3F800000, 0x3F000000, 0x7FC00000), (273, U64_MAX), (None, 0, 17, 83), (0, 1), (0, 1),
    ):
        actual = probe.graph(quality, function_count, taken, fallthrough, keep)
        valid = quality == 0x3F800000 and function_count != U64_MAX
        counts = [max(31, taken or 0), 63, 63, taken or 0] if valid else [0, 0, 0, 0]
        edge = (3, taken or 0, 7) if valid else (3, 0, 0)
        after = [edge]
        if fallthrough:
            after.append((1, 13, 9) if valid else (1, 0, 0))
        blocks = [
            dict(opcodes=[MOV, 0x797] if fallthrough else [MOV], offsets=[0x10 if keep else None, None] if fallthrough else [0x10]),
            dict(opcodes=[MOV], offsets=[0x20]),
            dict(opcodes=[MOV, RET], offsets=[0x30 if keep else None, None]),
            dict(opcodes=[0x7AD], offsets=[0x12]),
        ]
        expected = dict(instructions=blocks, edges=[after, [(2, 63, 11) if valid else (2, 0, 0)], [], []], block_counts=counts)
        assert actual == expected, (quality, function_count, taken, fallthrough, keep, actual, expected)
        witnesses.append(dict(quality_bits=quality, function_count=function_count, taken=taken, fallthrough=bool(fallthrough),
                              keep_offset=bool(keep), output=actual))
    return dict(cases=len(witnesses), native_phase_calls=3 * len(witnesses), witnesses=witnesses)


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
    _, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    result = dict(dll_sha256=digest, ranges=ranges, comparison=compare(image),
                  fixtures=["decoded single-fragment CFG and attached conditional-tail profile",
                            "assembler symbols and runtime allocation services"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
