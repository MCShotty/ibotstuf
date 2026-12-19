"""Replay Intel's live-register lookup at a jump-table promotion site."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RSP

from .audit_intel_icp_aggressive_index import REGISTER_COUNT
from .audit_intel_icp_index_vector import FETCH_LOAD, IMMEDIATE, LOCATION, MARKER, OPERANDS, REGISTER, SOURCE
from .audit_intel_icp_jump_registers import BC, EFLAGS, JUMP_TABLE, PROCEED, RBP, REJECT_FLAGS, SP, JumpRegisterProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import BUILDER, map_ranges


FIND_NAME = 0x1424F0
LOOKUP_START, LOOKUP_END = 0x35A7FC, 0x35A8AB
FLAGS_START = 0x35B037
RANGES = {
    "lookup_before_register_selection": (LOOKUP_START, LOOKUP_END),
    "get_or_initialize_liveness_analysis": (0x823440, 0x823527),
    "get_or_insert_instruction_position": (0x35D5F0, 0x35D6D8),
    "probe_position_buckets": (0x361B20, 0x361BD7),
    "read_live_out_state": (0x35D8E0, 0x35DAA9),
    "get_live_in_annotation": (0x335250, 0x335341),
    "live_flags_gate": (FLAGS_START, PROCEED),
}
ANALYSIS, POSITIONS, BLOCKS, SENTINEL, NODES, BLOCK, INDEX_OWNER, LIVE_OWNER = (
    0x1500000 + offset for offset in (0, 0x100, 0x200, 0x300, 0x400, 0x800, 0xA00, 0xA20)
)
ANALYSIS_SLOT = RBP + 0x3F0 + 0x30
WORDS = ANALYSIS + 0xC00
WORD_COUNT = (REGISTER_COUNT + 63) // 64
BUCKET_COUNT = 8
EMPTY, TOMBSTONE = -0x1000, -0x2000
INDEX_TAG, STATE_TAG = 0x74, 0x75


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(instructions[0x35A879], 1)) == b"JTIndexReg"
    assert image.get_string_at_rva(rip_target(instructions[0x35DA4C], 1)) == b"LivenessAnalysis"
    for site, mnemonic, operands in (
        (0x35A803, "call", "0x823440"), (0x35A817, "call", "0x35d5f0"), (0x35A837, "call", "0x35d8e0"),
        (0x35A85A, "cmove", "rax, qword ptr [rbp + 0xd8]"),
        (0x823450, "jne", "0x823520"), (0x823517, "call", "0x35dab0"),
        (0x35D8EF, "cmp", "byte ptr [r8], 0"), (0x35DA8C, "call", "0x335250"),
        (0x33526E, "call", "0x310a10"), (0x35B043, "jne", "0x35b0fe"),
        (0x35B076, "bt", "rcx, rdx"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, deferred_state_solver_rva=0x35DAB0,
                synthetic_inputs=["cached analysis", "instruction positions", "live register masks", "annotation IDs"])


class LiveStateProbe(JumpRegisterProbe):
    def __init__(self, image):
        super().__init__(image)
        inherited = ("lookup_before_register_selection", "live_flags_gate")
        new_code = tuple(span for role, span in RANGES.items() if role not in inherited)
        map_ranges(self.machine, image, (*new_code, (FIND_NAME, FIND_NAME + 1)), UC_PROT_READ | UC_PROT_EXEC)
        start, end = RANGES[inherited[0]]
        self.machine.mem_write(start, read_rva(image, start, end - start))
        self.machine.mem_map(ANALYSIS, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(FIND_NAME, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.find_name, begin=FIND_NAME, end=FIND_NAME)
        self.machine.hook_add(UC_HOOK_CODE, self.stop_at_end, begin=LOOKUP_END, end=LOOKUP_END)

    def intern_name(self, uc, address, size, data):
        pointer, length = self.get(uc.reg_read(UC_X86_REG_RDX), "QQ")
        assert (length, self.image.get_string_at_rva(pointer)) == (16, b"LivenessAnalysis")
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER
        self.intern_count += 1
        uc.reg_write(UC_X86_REG_RAX, STATE_TAG)

    def find_name(self, uc, address, size, data):
        pointer, length = self.get(uc.reg_read(UC_X86_REG_R8), "QQ")
        assert (length, self.image.get_string_at_rva(pointer)) == (10, b"JTIndexReg")
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER
        self.put(uc.reg_read(UC_X86_REG_RDX), "IB", INDEX_TAG, 1)

    def put_state(self, state, live):
        words = [0] * WORD_COUNT
        for register in live:
            words[register // 64] |= 1 << (register % 64)
        self.put(state, "QII", WORDS, WORD_COUNT, WORD_COUNT)
        self.put(state + 0x40, "I", REGISTER_COUNT)
        self.put(WORDS, f"{WORD_COUNT}Q", *words)
        return tuple(words)

    def seed_blocks(self, keys):
        self.put(ANALYSIS + 0x30, "Q", SENTINEL)
        self.put(ANALYSIS + 0x40, "Q", BLOCKS)
        self.put(ANALYSIS + 0x58, "Q", BUCKET_COUNT - 1)
        for i in range(BUCKET_COUNT):
            self.put(BLOCKS + 16 * i, "QQ", SENTINEL, SENTINEL)
        groups = {}
        for i, key in enumerate(keys):
            digest = 0xCBF29CE484222325
            for byte in struct.pack("<Q", key):
                digest = ((digest ^ byte) * 0x100000001B3) & ((1 << 64) - 1)
            groups.setdefault(digest & (BUCKET_COUNT - 1), []).append((NODES + i * 0x80, key))
        for bucket, entries in groups.items():
            self.put(BLOCKS + 16 * bucket, "QQ", entries[-1][0], entries[0][0])
            following = SENTINEL
            for node, key in reversed(entries):
                self.put(node + 8, "QQ", following, key)
                following = node
        return {key: NODES + i * 0x80 + 0x18 for i, key in enumerate(keys)}

    def lookup(self, kind, live, index, *, tombstone, cached_name):
        self.machine.mem_write(ANALYSIS, bytes(0x1000))
        self.intern_count = 0
        self.put(ANALYSIS_SLOT, "Q", ANALYSIS)
        self.put(ANALYSIS + 8, "IB", STATE_TAG if cached_name else 0, int(cached_name))
        self.put(ANALYSIS + 0x10, "Q", BC)
        found_position = kind != "unknown_instruction"
        self.put(ANALYSIS + 0x68, "QIII", POSITIONS, int(found_position), int(tombstone), BUCKET_COUNT)
        for i in range(BUCKET_COUNT):
            self.put(POSITIONS + 24 * i, "q", EMPTY)
        slot = (((SOURCE & 0xFFFFFFFF) >> 5) ^ (SOURCE & 0xFFFFFFFF)) >> 4 & (BUCKET_COUNT - 1)
        cell = POSITIONS + 24 * slot
        if tombstone:
            self.put(cell, "q", TOMBSTONE)
        from_instruction = kind in ("instruction", "missing_annotation")
        if found_position:
            if tombstone:
                cell = POSITIONS + 24 * ((slot + 1) & (BUCKET_COUNT - 1))
            self.put(cell, "QB7xQ", SOURCE, int(from_instruction), FETCH_LOAD if from_instruction else BLOCK)
        keys = (BLOCK + 0x800, BLOCK) if kind == "block" else (BLOCK + 0x800,)
        blocks = self.seed_blocks(keys)
        registers = ((REGISTER, 0x33),)
        self.put(INDEX_OWNER + 8, "H", index)
        self.put_instruction(SOURCE, OPERANDS, 0x7A7, 0, LOCATION, (
            *registers, (MARKER, 0), (IMMEDIATE, JUMP_TABLE), (IMMEDIATE, (INDEX_TAG << 56) | INDEX_OWNER),
        ))
        if kind == "instruction":
            expected = LIVE_OWNER + 8
            self.put_instruction(FETCH_LOAD, OPERANDS + 0x100, 0x7A7, 0, LOCATION + 4, (
                *registers, (MARKER, 0), (IMMEDIATE, (STATE_TAG << 56) | LIVE_OWNER),
            ))
        else:
            self.put_instruction(FETCH_LOAD, OPERANDS + 0x100, 0x7A7, 0, LOCATION + 4, registers)
            expected = blocks.get(BLOCK, 0)
        words = self.put_state(expected, live) if expected else ()
        self.put(RBP + 0xD8, "QQB", 0, 0, 0xA2)
        self.put(SP + 0x68, "QQ", BC, SOURCE)
        self.run(LOOKUP_START, LOOKUP_END, ((UC_X86_REG_RSP, SP), (UC_X86_REG_RDI, SOURCE)))
        assert self.get(RBP + 8, "Q")[0] == expected
        assert self.get(RBP + 0xE8, "B") == (0xA2 | int(not expected),)
        assert self.get(SP + 0x60, "H") == (index,)
        assert self.intern_count == int(from_instruction and not cached_name)
        assert self.get(ANALYSIS + 0xC, "B")[0] == int(from_instruction or cached_name)
        if not found_position:
            assert self.get(cell, "QB7xQ") == (SOURCE, 0, 0)
            assert self.get(ANALYSIS + 0x70, "II") == (1, 0)
        if expected:
            assert self.get(RBP + 0xD8, "Q") == (expected,)
            assert self.get(self.get(expected, "Q")[0], f"{WORD_COUNT}Q") == words
        else:
            assert self.get(RBP + 0xD8, "I") == (0x22,)
        stop = PROCEED if expected and EFLAGS not in live else REJECT_FLAGS
        self.run(FLAGS_START, stop, ((UC_X86_REG_RSP, SP),))
        return stop == PROCEED


def compare(probe):
    counts = dict(known_state=0, unavailable_state=0, allowed=0, flags_live=0)
    kinds = ("instruction", "block", "missing_annotation", "missing_block", "unknown_instruction")
    live_sets = ((), (EFLAGS,), (1, 65, 129, REGISTER_COUNT - 1), (EFLAGS, 64, 130))
    cases = product(kinds, live_sets, (0, 0x79, 0x124), (False, True), (False, True))
    for kind, live, index, tombstone, cached_name in cases:
        known = kind in ("instruction", "block")
        assert probe.lookup(kind, live, index, tombstone=tombstone, cached_name=cached_name) == (
            known and EFLAGS not in live
        )
        counts["known_state" if known else "unavailable_state"] += 1
        if known:
            counts["flags_live" if EFLAGS in live else "allowed"] += 1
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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(LiveStateProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
