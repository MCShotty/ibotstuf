"""Replay Intel's cold region spill-exclusion scan and memory sanitizer handoff."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX

from ibot.reference.mispredict import (
    TEMPORARY_GPR_CANDIDATES, region_spill_exclusions, sanitize_memory_address, scratch_spill_records,
)
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_icp_jump_registers import REG_CLASS_TABLE
from .audit_intel_icp_live_transfer import IMPLICIT_REGISTERS, REGISTER_COUNT, WORD_COUNT, words
from .audit_intel_mispredict_legality import REGION
from .audit_intel_mispredict_region_entry import block
from .audit_intel_mispredict_scratch import EMPTY, EXCLUSIONS, FRAME_REGISTER, MRI
from .audit_intel_mispredict_spills import SpillProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, DESCRIPTORS, VTABLE, map_ranges


COLLECT, NORMALIZE, INIT_WIDTHS = 0x30FB20, 0x30F5C0, 0x30F3E0
CLASS_COUNT = 0x86
ALIASES, MASKS, WIDTHS = 0x5420000, 0x5428000, 0x542F000
METHODS = {0x688: COLLECT, 0x648: NORMALIZE, 0x668: 0x3A01C0, 0x3B8: 0x39E130, 0x8F8: 0x39A340}
RANGES = {
    "register_class_table_setup": (0x2DB7E5, 0x2DB81F),
    "initialize_register_widths": (INIT_WIDTHS, 0x30F59B),
    "collect_explicit_and_implicit_register_aliases": (COLLECT, 0x30FFB4),
    "build_exclusions_from_used_register_mask": (NORMALIZE, 0x30F7D9),
    "choose_widest_register_alias": (0x3A01C0, 0x3A02B7),
    "is_x86_prefix": (0x39E130, 0x39E14D),
    "is_cfi_record": (0x39A340, 0x39A347),
    "probe_normalized_register_set": (0x311760, 0x311824),
    "initialize_cold_spill_exclusions": (0x859518, 0x859717),
}
EXTRA_OPCODES = {"CFI_INSTRUCTION": 3, "ADDR32_PREFIX": 0x2A4, "ADD64rr": 0x274, "CQO": 0x53B,
                 "LAHF": 0x807, "MUL64r": 0xAA4, "XOR32rr": 0x4CFC}


def register_classes(image):
    base = image.OPTIONAL_HEADER.ImageBase
    for index in range(CLASS_COUNT):
        rva = REG_CLASS_TABLE + index * 32
        data = read_rva(image, rva, 32)
        registers, = struct.unpack_from("<Q", data)
        count, _, _, bits = struct.unpack_from("<4H", data, 20)
        begin, end = registers - base, registers - base + count * 2
        ids = struct.unpack(f"<{count}H", read_rva(image, begin, end - begin))
        yield rva, begin, end, bits >> 3, ids


def descriptor_registers(image, opcode):
    address = DESCRIPTORS - opcode * 32
    descriptor = read_rva(image, address, 32)
    if opcode == 3 or descriptor[24] & 0x7F == 10:
        return None
    count = descriptor[8] + descriptor[9]
    origin, = struct.unpack_from("<H", descriptor)
    index, = struct.unpack_from("<H", descriptor, 10)
    return struct.unpack(f"<{count}H", read_rva(image, address + 2 * ((origin + 1) * 16 + index), count * 2))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for slot, target in METHODS.items():
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8)) == (base + target,)
    assert instructions[0x2DB7E5].operands[1].imm == CLASS_COUNT
    assert rip_target(instructions[0x2DB814], 1) == REG_CLASS_TABLE
    for site, mnemonic, operands in (
        (0x859550, "jne", "0x859717"), (0x859584, "cmp", "rax, qword ptr [rsi + 0x30]"),
        (0x85958A, "cmp", "rax, qword ptr [rsi + 0x38]"), (0x8595C2, "call", "qword ptr [rax + 0x688]"),
        (0x8595ED, "call", "qword ptr [rax + 0x648]"), (0x859665, "call", "qword ptr [rax + 0x540]"),
        (0x30F56E, "mov", "byte ptr [rdx + rcx], r8b"), (0x30FE6A, "cmp", "byte ptr [rdx], 1"),
        (0x30F692, "call", "qword ptr [rax + 0x668]"), (0x3A027B, "cmovbe", "dx, di"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    rows = tuple(register_classes(image))
    classes = [(rva, width, ids) for rva, _, _, width, ids in rows]
    digest = hashlib.sha256(json.dumps(classes).encode()).hexdigest()
    return dict(ranges=ranges, register_classes=len(rows), class_members_and_widths_sha256=digest,
                synthetic_inputs=["decoded region and live masks", "candidate register pool and standard runtime services"])


class ColdSpillProbe(SpillProbe):
    opcodes = {**SpillProbe.opcodes, **EXTRA_OPCODES}

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        classes = tuple(register_classes(image))
        table = (REG_CLASS_TABLE, REG_CLASS_TABLE + 32 * CLASS_COUNT)
        map_ranges(self.machine, image, (table, IMPLICIT_REGISTERS, *((start, end) for _, start, end, _, _ in classes)),
                   UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ALIASES, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        for slot, method in METHODS.items():
            self.put(VTABLE + slot, "Q", method)
        _, uses, _ = decode_aliases(image)
        self.alias_sets = {register: frozenset(aliases) for register, aliases in uses.items()}
        self.put(BUILDER + 0x1A8, "Q", ALIASES)
        for register, aliases in self.alias_sets.items():
            self.write_mask(ALIASES + 72 * register, MASKS + WORD_COUNT * 8 * register, words(aliases))
        widths = [0] * REGISTER_COUNT
        for address, start, _, width, ids in classes:
            self.put(address, "Q", start)
            for register in ids:
                widths[register] = width & 0xFF
        self.widths = tuple(widths)
        self.put(MRI + 0x18, "QI", REG_CLASS_TABLE, CLASS_COUNT)
        self.put(BUILDER + 0x60, "Q", MRI)
        self.put(BUILDER + 0x1D8, "3Q", WIDTHS, WIDTHS, WIDTHS + REGISTER_COUNT)
        self.call(INIT_WIDTHS, ((UC_X86_REG_RCX, BUILDER),), count=40_000)
        assert tuple(self.machine.mem_read(WIDTHS, REGISTER_COUNT)) == self.widths
        assert self.get(BUILDER + 0x1D8, "3Q") == (WIDTHS, WIDTHS + REGISTER_COUNT, WIDTHS + REGISTER_COUNT)
        self.machine.hook_add(UC_HOOK_CODE, self.note_instruction, begin=COLLECT, end=COLLECT)

    def note_instruction(self, uc, address, size, data):
        builder, instruction, _, _ = self.arguments()
        assert builder == BUILDER
        self.collected.append(self.move_ids[instruction])

    def prepare_cold(self, pool, blocks, reverse, use_live):
        self.prepare_spills(pool, use_live, reverse)
        self.stage_blocks(blocks)
        self.instruction_ids = self.move_ids
        if use_live:
            assert all(len(rows) == 2 for rows in blocks.values())
            live = {(label, ordinal): TEMPORARY_GPR_CANDIDATES for label in blocks for ordinal in (-1, 0, 1)}
            self.seed_liveness(tuple(blocks), live, set())
        self.seed_register_set(REGION, (), 2)
        self.seed_register_set(EXCLUSIONS, (), 2)
        self.collected = []

    def cached_exclusions(self):
        pointer, count, tombstones, capacity = self.get(REGION, "Q3I")
        assert tombstones == 0
        result = frozenset(register for register in self.get(pointer, f"{capacity}H") if register != EMPTY)
        assert len(result) == count
        return result


def expected_exclusions(probe, blocks):
    touched = set()
    for label in (1, 2):
        for row in blocks[label]:
            implicit = descriptor_registers(probe.image, probe.opcodes[row.opcode])
            if implicit is not None:
                touched.update(implicit)
                touched.update(value for kind, value in row.operands if kind == REGISTER)
    return region_spill_exclusions(touched, probe.alias_sets, probe.widths, FRAME_REGISTER)


def compare(image):
    probe = ColdSpillProbe(image)
    digest = hashlib.sha256()
    totals = dict(register_width_entries=len(probe.widths), cold_regions=0, inspected_instructions=0, exclusions=0,
                  cached_replays=0, fresh_spills=0, unavailable=0, integrated_sanitize_regions=0, gep_pairs=0)
    rax, rcx, rdx, r8, r9, r15 = ((REGISTER, i) for i in (51, 54, 56, 119, 120, 126))
    cf = Instruction("CFI_INSTRUCTION", 0, 0x15, (r9,))
    prefix = Instruction("ADDR32_PREFIX", 0, 0x23, (r15,))
    nop = Instruction("NOOP", 0, 0x91, ())
    mul = Instruction("MUL64r", 0, 0x13, (r8,))
    memory = ((REGISTER, 54), (IMMEDIATE, 1), (REGISTER, 56), (IMMEDIATE, -64), (REGISTER, 0))
    load = Instruction("MOV64rm", 0x40, 0x44, (rax, *memory))
    store = Instruction("MOV64mr", 0, 0x45, (*memory, rdx))
    choices = ((), (nop,), (cf, prefix), (mul, load), (Instruction("CQO", 0, 0x16, ()),),
               (Instruction("LAHF", 0, 0x29, ()), Instruction("XOR32rr", 0, 0x33, ((REGISTER, 22),) * 3)),
               (Instruction("LEAVE64", 0, 0x82, ()), Instruction("ADD64rr", 0, 0x83, (rcx, rcx, r9))),
               (Instruction("MOV64rr", 0, 0x11, ((REGISTER, 2), r15)), nop))
    hard_pool = frozenset((51, 53, 54, 56, 119, 120, 126, FRAME_REGISTER))
    for left, right, reverse, pool in product(choices, choices, (False, True), (hard_pool, frozenset((51, 54, 56)), frozenset())):
        blocks = {0: (Instruction("MOV64rr", 0, 0x31, (r15, (REGISTER, 53))),), 1: left, 2: right, 3: (mul,)}
        probe.prepare_cold(pool, blocks, reverse, False)
        expected = expected_exclusions(probe, blocks)
        select = min(pool - expected, default=None)
        actual, reads = probe.request(1, -1)
        assert actual == (select, select is not None) and not reads
        assert probe.cached_exclusions() == expected
        visits = tuple((label, i) for label in (1, 2) for i in range(len(blocks[label])))
        assert tuple(probe.collected) == visits
        before = probe.allocations.copy()
        assert probe.request(1, -1)[0] == actual and probe.allocations == before and tuple(probe.collected) == visits
        digest.update(json.dumps((actual, sorted(expected), visits)).encode())
        totals["cold_regions"] += 1
        totals["cached_replays"] += 1
        totals["inspected_instructions"] += len(visits)
        totals["exclusions"] += len(expected)
        totals["fresh_spills" if select is not None else "unavailable"] += 1

    for left, right, reverse, use_live, pool in product((load, store), (load, store), (False, True), (False, True),
                                                        (hard_pool, frozenset((51, 54, 56)))):
        blocks = {0: (load, nop), 1: (left, nop), 2: (right, nop), 3: (nop, load)}
        probe.prepare_cold(pool, blocks, reverse, use_live)
        before = {label: tuple(row for _, row in rows) for label, rows in probe.read_blocks(blocks).items()}
        excluded = expected_exclusions(probe, blocks)
        register = min(pool - excluded, default=None)
        probe.checks, probe.return_sites = [], []
        accepted, actual, _ = probe.sanitize(blocks, {})
        actual = {label: tuple(row for _, row in rows) for label, rows in actual.items()}
        assert accepted == (register is not None) and probe.cached_exclusions() == excluded
        if register is not None:
            for label in (1, 2):
                row, tail = before[label]
                gep, copied = sanitize_memory_address(row, int(row.opcode == "MOV64rm"), register)
                before[label] = (gep, copied, tail)
            save, restore = scratch_spill_records(register, probe.names[register])
            assert probe.snapshot() == ((save.slot,), (save,), (restore,)) and probe.fresh == 1
            totals["gep_pairs"] += 2
        else:
            assert probe.snapshot() == ((), (), ()) and probe.fresh == 0
        assert actual == before
        total_reads = (12 if accepted else 6) if use_live else 0
        assert len(probe.checks) == total_reads
        digest.update(json.dumps((accepted, actual, probe.snapshot())).encode())
        totals["integrated_sanitize_regions"] += 1
    return dict(**totals, result_sha256=digest.hexdigest())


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
