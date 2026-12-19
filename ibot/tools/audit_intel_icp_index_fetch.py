"""Replay the original aggressive index-promotion fetch extraction."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX,
    UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14,
)

from ..reference.decoded_jump_promotion import movable_index_fetches
from ..reference.x86_shortening import Instruction
from .audit_intel_icp_aggressive_index import (
    ADD32rr, ADD64rr, AGGRESSIVE, BC, BITS, ECX, FRAME, INSTRUCTIONS, JMP64r, LEA64r,
    MOVSX64rm32, NAME_IDS, RAX, RCX, RDX, SP, STATE, AggressiveIndexProbe,
)
from .audit_intel_icp_index_vector import BUILDER, HEAP, IMMEDIATE, INPUT, MARKER, REGISTER
from .audit_intel_icp_target_vector import VTABLE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


START, STOP = 0x358899, 0x358C04
INSERT_FETCHES, INSERT_STOP = 0x35927A, 0x35934B
STRING_HASH, HASH_BODY = 0x32ED20, 0x56F4D0
LOCK, UNLOCK, MEMCMP = 0x3B5EB8, 0x3B5EC8, 0x172C660
PSEUDO, PSEUDO_SLOT = 0x39A110, 0x68
LEA_NAME, RELATED_NAME = b"PICJumpTableLEA", b"PICJumpTableRelatedInstr"
NAME_RVAS = {LEA_NAME: 0x1F75B48, RELATED_NAME: 0x1F0C450}
MOV64ri = 0x9EE
TABLE, ENTRIES, KEY, FUNCTION, BLOCK = (
    INPUT + offset for offset in (0x2080, 0x2180, 0x2240, 0x2300, 0x2700)
)
OUTPUT, OUTPUT_BLOCKS, GUARD, FALLBACK = (
    INPUT + offset for offset in (0x2B00, 0x2B20, 0x2B40, 0x2C40)
)
RANGES = {
    "copy_and_erase_fetches": (START, STOP),
    "prepend_fetches_to_fallback": (INSERT_FETCHES, INSERT_STOP),
    "update_instruction_count": (0x2C5D20, 0x2C5D5D),
    "classify_pseudo_instruction": (PSEUDO, 0x39A12B),
    "move_remaining_instructions": (0x2AF220, 0x2AF303),
    "find_annotation_name": (0x32EAE0, 0x32EB95),
    "reverse_fetches": (0x3527E0, 0x35290F),
    "insert_instruction": (0x11A7D0, 0x11AC51),
    "copy_instruction": (0x11B0C0, 0x11B157),
    "move_instruction": (0x11B1E0, 0x11B2AA),
}
INHERITED_PAGES = ("update_instruction_count", "classify_pseudo_instruction", "move_remaining_instructions")
HASH_CODE = ((STRING_HASH, 0x32ED44), (HASH_BODY, 0x56FAE6))
HASH_DATA = (0x1BF79B0, 0x1BF7A30)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x358B43], 0) == AGGRESSIVE
    for site, literal in ((0x3588CA, RELATED_NAME), (0x3589CA, LEA_NAME), (0x358A6C, RELATED_NAME)):
        assert rip_target(instructions[site], 1) == NAME_RVAS[literal]
        assert image.get_string_at_rva(NAME_RVAS[literal]) == literal
    for site, mnemonic, operands in (
        (0x3588AE, "je", "0x358c04"), (0x3588B7, "jne", "0x358c04"), (0x3588C0, "je", "0x358c04"),
        (0x358969, "je", "0x3589c2"), (0x358AEB, "jne", "0x358b43"),
        (0x358B26, "cmp", "ecx, r14d"), (0x358B4A, "jne", "0x35896b"), (0x358B77, "jae", "0x35896b"),
        (0x358BB4, "call", "0x2af3f0"), (0x358BC5, "call", "0x2c5d20"), (0x358BD6, "call", "0x2af220"),
        (0x358BEE, "add", "qword ptr [r12 + 8], -0x20"), (0x358BF4, "jmp", "0x3588c6"),
        (0x3592A5, "call", "0x3527e0"), (0x359303, "mov", "rdi, qword ptr [rax - 8]"),
        (0x35930A, "mov", "rbx, qword ptr [rdi]"), (0x359323, "call", "0x11a7d0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    assert struct.unpack("<Q", read_rva(image, VTABLE + PSEUDO_SLOT, 8))[0] == image.OPTIONAL_HEADER.ImageBase + PSEUDO
    hashes = {
        hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
        for start, end in (*HASH_CODE, HASH_DATA)
    }
    return dict(ranges=ranges, hashes=hashes, runtime_callbacks={"lock": LOCK, "unlock": UNLOCK, "memcmp": MEMCMP})


class IndexFetchProbe(AggressiveIndexProbe):
    def __init__(self, image):
        super().__init__(image)
        inherited = (*INHERITED_PAGES, "copy_instruction", "move_instruction")
        new_code = tuple(span for name, span in RANGES.items() if name not in inherited)
        map_ranges(self.machine, image, (*new_code, *HASH_CODE), UC_PROT_READ | UC_PROT_EXEC)
        map_ranges(self.machine, image, (
            *((rva, rva + len(name) + 1) for name, rva in NAME_RVAS.items()), HASH_DATA,
        ), UC_PROT_READ)
        for key in inherited:
            start, end = RANGES[key]
            self.machine.mem_write(start, read_rva(image, start, end - start))
        self.machine.mem_map(LOCK & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for site, callback in ((LOCK, self.lock), (UNLOCK, self.unlock), (MEMCMP, self.compare_bytes)):
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        self.put(VTABLE + PSEUDO_SLOT, "Q", PSEUDO)
        self.put(BLOCK + 0x68, "Q", FUNCTION)
        self.put(FUNCTION + 0xA0, "Q", BC)
        self.seed_annotation_names()
        assert self.opcode_name(MOV64ri) == "MOV64ri"

    def seed_annotation_names(self):
        buckets = 8
        self.put(BUILDER + 0x70, "QIIII", TABLE, buckets, len(NAME_RVAS), 0, 12)
        self.put(TABLE + buckets * 8, "Q", 2)
        used = set()
        for i, (name, addr) in enumerate(NAME_RVAS.items()):
            self.put(KEY, "QQ", addr, len(name))
            digest = self.call(STRING_HASH, ((UC_X86_REG_RCX, KEY),))
            bucket = digest & (buckets - 1)
            step = 1
            while bucket in used:
                bucket = (bucket + step) & (buckets - 1)
                step += 1
            used.add(bucket)
            entry = ENTRIES + 0x40 * i
            self.put(entry, "QI", len(name), NAME_IDS[name])
            self.machine.mem_write(entry + 12, name + b"\0")
            self.put(TABLE + 8 * bucket, "Q", entry)
            self.put(TABLE + 8 * buckets + 8 + 4 * bucket, "I", digest)

    def lock(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER + 0x198 and not self.locked
        self.locked = True

    def unlock(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == BUILDER + 0x198 and self.locked
        self.locked = False

    def compare_bytes(self, uc, address, size, data):
        length = uc.reg_read(UC_X86_REG_R8)
        actual = uc.mem_read(uc.reg_read(UC_X86_REG_RCX), length)
        expected = uc.mem_read(uc.reg_read(UC_X86_REG_RDX), length)
        uc.reg_write(UC_X86_REG_RAX, (actual > expected) - (actual < expected))

    def prepare_fetches(self, pattern):
        memory = ((REGISTER, RCX), (IMMEDIATE, 4), (REGISTER, RDX), (IMMEDIATE, 0), (REGISTER, 0))
        fixtures = {
            ".": (ADD64rr, ((REGISTER, RAX),) * 3, ()),
            "L": (LEA64r, ((REGISTER, RCX), *memory), (LEA_NAME,)),
            "M": (MOVSX64rm32, ((REGISTER, RAX), *memory), (RELATED_NAME,)),
            "A": (ADD64rr, ((REGISTER, RDX), (REGISTER, RAX), (REGISTER, RCX)), (RELATED_NAME,)),
            "U": (ADD64rr, ((REGISTER, RAX), (REGISTER, RAX), (REGISTER, RCX)), ()),
            "u": (ADD32rr, ((REGISTER, ECX),) * 3, ()),
            "W": (MOV64ri, ((REGISTER, RCX), (IMMEDIATE, 0)), ()),
            "I": (MOV64ri, ((REGISTER, RAX), (IMMEDIATE, RCX)), ()),
            "J": (JMP64r, ((REGISTER, RDX),), ()),
        }
        for i, token in enumerate(pattern):
            opcode, operands, tags = fixtures[token]
            if tags:
                operands += ((MARKER, 0), *((IMMEDIATE, NAME_IDS[tag] << 56) for tag in tags))
            address = INSTRUCTIONS + 32 * i
            storage = self.reserve(len(operands) * 16)
            self.put_instruction(address, storage, opcode, 0, i + 1, operands)
        end = INSTRUCTIONS + 32 * len(pattern)
        self.put(BLOCK, "QQQ", INSTRUCTIONS, end, end)
        return tuple(self.instruction(addr) for addr in range(INSTRUCTIONS, end, 32))

    def rewrite(self, pattern, *, jump_table, by_target, aggressive, always, live):
        self.heap_cursor = HEAP
        self.allocations = {}
        self.locked = False
        before = self.prepare_fetches(pattern)
        self.put(BLOCK + 0xA8, "I", 0)
        self.put(FRAME - 0x50, "Q", int(jump_table))
        self.put(FRAME + 0xC8, "Q", 0)
        self.put(FRAME + 0xE0, "Q", STATE if live is not None else 0)
        self.put(BITS, "Q", live if live is not None else 0)
        self.put(AGGRESSIVE, "B", int(always))
        for register, value in (
            (UC_X86_REG_RBP, FRAME), (UC_X86_REG_RSP, SP), (UC_X86_REG_RSI, int(jump_table)),
            (UC_X86_REG_R12, BLOCK), (UC_X86_REG_R13, BUILDER), (UC_X86_REG_R14, int(by_target)),
            (UC_X86_REG_RDI, int(aggressive)),
        ):
            self.machine.reg_write(register, value)
        self.machine.emu_start(START, STOP, count=40000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == STOP and not self.locked
        begin, end, capacity = self.get(SP + 0x60, "QQQ")
        first, last, original_capacity = self.get(BLOCK, "QQQ")
        assert begin <= end <= capacity and (end - begin) % 32 == 0
        assert first == INSTRUCTIONS and first <= last <= original_capacity
        assert original_capacity - first == 32 * len(pattern) and (last - first) % 32 == 0
        removed = tuple(self.instruction(addr) for addr in range(begin, end, 32))
        retained = tuple(self.instruction(addr) for addr in range(first, last, 32))
        assert self.get(BLOCK + 0xA8, "I") == (0,)
        owned = {self.get(addr + 0x10, "Q")[0] for addr in (*range(first, last, 32), *range(begin, end, 32))}
        if begin:
            owned.add(begin)
        assert owned == self.allocations.keys()
        return before, removed, retained

    def prepend_to_fallback(self, removed, *, capacity, by_target=False, aggressive=True, fallback=None):
        self.put(OUTPUT_BLOCKS, "QQ", GUARD, FALLBACK)
        self.put(OUTPUT, "QQQ", OUTPUT_BLOCKS, OUTPUT_BLOCKS + 16, OUTPUT_BLOCKS + 16)
        guard_storage = self.reserve(32)
        guard_operands = self.reserve(32)
        guard = (0x797, ((IMMEDIATE, 64), (IMMEDIATE, 4)))
        self.put_instruction(guard_storage, guard_operands, guard[0], 0, 100, guard[1])
        self.put(GUARD, "QQQ", guard_storage, guard_storage + 32, guard_storage + 32)

        if fallback is None:
            fallback = ((MOV64ri, 0, 101, ((REGISTER, RAX), (IMMEDIATE, 42))),
                        (JMP64r, 0, 102, ((REGISTER, RDX),)))
        assert 0 < len(fallback) <= capacity
        body = self.reserve(32 * capacity)
        original_end = body + 32 * len(fallback)
        self.put(FALLBACK, "QQQ", body, original_end, body + 32 * capacity)
        self.put(FALLBACK + 0x68, "Q", FUNCTION)
        self.put(FALLBACK + 0xA8, "I", 0)
        for i, (opcode, flags, location, operands) in enumerate(fallback):
            self.put_instruction(body + 32 * i, self.reserve(16 * len(operands)), opcode, flags, location, operands)
        prior = tuple(self.instruction(address) for address in range(body, original_end, 32))
        original_guard = self.instruction(guard_storage)
        self.put(SP + 0x20, "BB", int(by_target), int(aggressive))
        self.machine.reg_write(UC_X86_REG_R12, OUTPUT)
        self.machine.emu_start(INSERT_FETCHES, INSERT_STOP, count=40000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == INSERT_STOP
        assert self.get(GUARD, "QQQ") == (guard_storage, guard_storage + 32, guard_storage + 32)
        assert self.instruction(guard_storage) == original_guard
        assert self.get(OUTPUT_BLOCKS, "QQ") == (GUARD, FALLBACK)
        begin, end, limit = self.get(FALLBACK, "QQQ")
        assert begin < end <= limit and (end - begin) % 32 == 0
        placed = tuple(self.instruction(addr) for addr in range(begin, end, 32))
        assert placed == removed + prior, (placed, removed, prior, capacity)
        assert (begin == body) == (len(placed) <= capacity)
        temp_begin, temp_end = self.get(SP + 0x60, "QQ")
        assert tuple(self.instruction(addr) for addr in range(temp_begin, temp_end, 32)) == removed[::-1]
        return placed


def compare(probe):
    def check(pattern, removable_lea, jump_table, by_target, aggressive, always, live):
        before, removed, retained = probe.rewrite(
            pattern, jump_table=jump_table, by_target=by_target, aggressive=aggressive, always=always, live=live,
        )
        active = jump_table and not by_target and aggressive
        lea = removable_lea and (always or (live is not None and not live & (1 << RCX)))
        cut = tuple(active and (entry in "MA" or (entry == "L" and lea)) for entry in pattern)
        assert removed == tuple(inst for inst, erase in zip(before, cut) if erase), (pattern, live, always)
        assert retained == tuple(inst for inst, erase in zip(before, cut) if not erase), (pattern, live, always)
        if active:
            selected = movable_index_fetches(tuple(Instruction(*row) for row in before),
                                             NAME_IDS[RELATED_NAME], NAME_IDS[LEA_NAME],
                                             live_out=live, always_move_lea=always)
            assert tuple(before[i] for i in selected) == removed

    states = (None, 0, 1 << RCX, 1 << ECX)
    counts = dict(mode_gates=0, fetch_and_lea=0, fallback_placements=0)
    for (jump_table, by_target, aggressive, always), live in product(product((False, True), repeat=4), states):
        check("LMAJ", True, jump_table, by_target, aggressive, always, live)
        counts["mode_gates"] += 1

    patterns = (
        ("", False), ("J", False), ("LJ", True), (".LMAJ", True), ("LUMAJ", False),
        ("LuMAJ", True), ("LWMAJ", False), ("LIMAJ", True), ("LMAUJ", True), ("MLAJ", True),
        ("MAJ", False), ("MAL", True), ("L", True),
    )
    for (pattern, removable_lea), always, live in product(patterns, (False, True), states):
        check(pattern, removable_lea, True, False, True, always, live)
        counts["fetch_and_lea"] += 1
    for (pattern, jump_table, by_target, aggressive), capacity in product((
        ("LMAJ", True, False, True), ("LUMAJ", True, False, True), ("LJ", True, False, True),
        ("J", True, False, True), ("LMAJ", True, True, True), ("LMAJ", True, False, False),
        ("LMAJ", False, False, True),
    ), (2, 8)):
        _, removed, _ = probe.rewrite(pattern, jump_table=jump_table, by_target=by_target,
                                     aggressive=aggressive, always=True, live=None)
        probe.prepend_to_fallback(removed, capacity=capacity, by_target=by_target, aggressive=aggressive)
        counts["fallback_placements"] += 1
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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(IndexFetchProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
