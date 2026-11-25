"""Replay Intel's complete restore-register stage and its block-local slot cache."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RSP

from ibot.reference.mispredict import (
    SpillRecord, TEMPORARY_GPR_CANDIDATES, block_spill_records, plan_block_restore_slots, region_restore_candidates,
    walk_region,
)
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_icp_live_transfer import words
from .audit_intel_mispredict_legality import REGION
from .audit_intel_mispredict_memory_gep import REMAP
from .audit_intel_mispredict_region_entry import EMPTY_KEY, OWNER, node
from .audit_intel_mispredict_restore_candidates import RestoreCandidateProbe, writes
from .audit_intel_mispredict_restore_records import RANGES as PLACEMENT_RANGES, STAGE, TOMBSTONE, TOMBSTONE_KEY, decode_spill_record
from .audit_intel_mispredict_scratch import EMPTY, LIVE, POOL_BITS
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


SNAPSHOT = 0x85ED00
RANGES = {
    "restore_registers_stage": PLACEMENT_RANGES["restore_registers_stage"],
    "visit_interior_nodes_for_restores": PLACEMENT_RANGES["visit_interior_nodes_for_restores"],
    "find_and_update_block_spill_slots": (0x85F880, 0x8603EE),
    "grow_block_slot_map": (0x85F1C0, 0x85F2A4),
    "initialize_register_slot_map": (0x34D6C0, 0x34D789),
    "grow_register_slot_map": (0x34D790, 0x34D8FC),
    "find_register_slot": (0x351E20, 0x351ECC),
    "get_region_node_name": (0x857B60, 0x857D4B),
    "copy_region_node_name": (0x360F0, 0x361B3),
    "append_to_region_slot_name": (0x36200, 0x3638F),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(instructions[0x85FE7E], 1)) == b"."
    for site, mnemonic, operands in (
        (0x85FB49, "cmp", "word ptr [rax + 8], r15w"), (0x85FDA2, "mov", "word ptr [rdx + 8], r12w"),
        (0x85FE73, "call", "0x857b60"), (0x85FE88, "call", "0x36200"), (0x85FECC, "call", "0x36200"),
        (0x85FFC9, "call", "0x85df50"), (0x8603D3, "mov", "word ptr [rdx], r12w"),
        (0x8603E2, "mov", "word ptr [rdx + 8], ax"), (0x8603E6, "mov", "qword ptr [rdx + 0x10], r15"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, synthetic_inputs=["decoded region and instructions, register pool and live masks",
                                                "block names, dominance records and runtime allocation"])


class RestoreSlotProbe(RestoreCandidateProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.hook_del(self.candidate_hook)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1EE2C1C, 0x1EE2C1E),), UC_PROT_READ, reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.record_slot_map, begin=SNAPSHOT, end=SNAPSHOT)

    def note_source(self, uc, address, size, data):
        pointer = uc.reg_read(UC_X86_REG_RDI)
        self.sources.append(self.instruction_ids[pointer])

    def record_slot_map(self, uc, address, size, data):
        stack = uc.reg_read(UC_X86_REG_RSP)
        table, count, tombstones, capacity = self.get(stack + 0x20, "Q3I")
        assert tombstones == 0
        if table:
            assert self.allocations[table] == 32 * capacity
            self.tables.add(table)
        self.inner_rows = {}
        for i in range(capacity):
            address = table + i * 32
            owner, entries, rows, tombstones, buckets = self.get(address, "QQ3I")
            if owner in (EMPTY_KEY, TOMBSTONE_KEY):
                continue
            assert tombstones == 0 and self.allocations[entries] == 24 * buckets
            self.tables.add(entries)
            values = []
            for j in range(buckets):
                register, written, slot = self.get(entries + j * 24, "H6xH6xQ")
                if register not in (EMPTY, TOMBSTONE):
                    values.append((register, written, self.slot_name(slot)))
            assert len(values) == rows
            self.inner_rows[self.node_ids[owner]] = tuple(values)
        assert len(self.inner_rows) == count

    def read_record(self, address, kind, table, label):
        if kind == 5:
            return decode_spill_record(self, address, table)
        return super().read_record(address, kind, table, label)

    def restore(self, graph, exit_block, blocks, use_live, live_registers, pool):
        self.prepare_nested(graph, {0: exit_block}, {0: 3}, frozenset())
        region = self.nested()
        assert region.admitted
        self.prepare_ordering(0, exit_block, (0, *dict(region.members)[0], exit_block), False)
        assert self.synthesize()[0]
        self.stage_blocks(blocks)
        self.instruction_ids = self.move_ids.copy()
        live = {(label, ordinal): live_registers.get(label, frozenset())
                for label in blocks for ordinal in (-1, 0, 1)}
        self.seed_liveness(tuple(blocks), live, set())
        self.seed_dominance(graph, ())
        for label in blocks:
            name = f"b{label}".encode("ascii")
            self.machine.mem_write(node(label) + 0x20, name + b"\0")
            self.put(node(label) + 0x30, "2Q", len(name), 15)
        self.put(REGION + 0x70, "Q", REMAP)
        self.machine.mem_write(REMAP, bytes(0x48))
        self.put(REMAP + 8, "QII", REMAP + 0x18, 0, 2)
        self.put(REMAP + 0x28, "QII", REMAP + 0x38, 0, 2)
        self.write_mask(OWNER + 0x180, POOL_BITS, words(pool))
        self.put(LIVE, "B", use_live)
        self.sources, self.checks, self.tables = [], [], set()
        self.inner_rows = None
        original = self.read_blocks(blocks)
        before = set(self.allocations)
        result = self.call(STAGE, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, REGION)), count=240_000)
        assert result == 1 and self.inner_rows is not None
        assert self.tables.isdisjoint(self.allocations)
        source = tuple((label, index) for label in walk_region(0, exit_block, region.links)
                       if label not in (0, exit_block) for index in range(len(blocks[label])))
        assert tuple(self.sources) == source
        vector, count, capacity = self.get(REMAP + 8, "QII")
        assert count <= capacity
        slots = self.get(vector, f"{count}Q")
        current = self.read_blocks(blocks)
        added = {addr for rows in current.values() for addr, row in rows if isinstance(row, SpillRecord)}
        expected_allocations = before | set(slots) | added
        if vector != REMAP + 0x18:
            expected_allocations.add(vector)
        assert self.allocations.keys() == expected_allocations
        return (region.links, self.inner_rows, tuple(self.slot_name(slot) for slot in slots),
                {label: tuple(row for _, row in values) for label, values in original.items()},
                {label: tuple(row for _, row in values) for label, values in current.items()})


def compare(image):
    probe = RestoreSlotProbe(image)
    digest = hashlib.sha256()
    totals = dict(regions=0, original_records=0, written_slot_rows=0, named_slots=0, widened_alias_slots=0,
                  retained_narrow_slots=0, repeated_same_alias_writes=0, successor_live_reads=0, no_spill_regions=0)
    rax, rcx, rdx, r8, eax = ((REGISTER, register) for register in (51, 54, 56, 119, 22))
    def inst(name, operands, location):
        return Instruction(name, location & 7, location, operands)

    nop = inst("NOOP", (), 0x10)
    ah = inst("LAHF", (), 0x20)
    low_ax = inst("XOR32rr", (eax, eax, eax), 0x30)
    wide_ax = inst("ADD64rr", (rax, rax, rcx), 0x40)
    mul = inst("MUL64r", (r8,), 0x50)
    mem = inst("MOV64rm", (rdx, rcx, (IMMEDIATE, 1), r8, (IMMEDIATE, 32), (REGISTER, 0)), 0x60)
    patterns = ((nop, nop), (ah, low_ax), (low_ax, wide_ax), (wide_ax, low_ax), (wide_ax, wide_ax), (mul, mem), (mem, ah))
    shapes = ({0: (1, 2), 1: (3,), 2: (3,), 3: ()}, {0: (1, 2), 1: (4,), 2: (3,), 3: (4,), 4: ()})
    pools = (frozenset(), frozenset((51, 56)), frozenset((28, 51, 54, 56, 119)))
    for raw_graph, reverse, (left_id, left), (right_id, right), pool, live_mode in product(
        shapes, (False, True), enumerate(patterns), enumerate(patterns), pools, (None, frozenset(), frozenset((51, 119))),
    ):
        graph = {label: targets[::-1] if reverse else targets for label, targets in raw_graph.items()}
        exit_block = max(graph)
        blocks = {label: (nop, nop) for label in graph}
        blocks[1], blocks[2] = left, right
        if 3 != exit_block:
            blocks[3] = patterns[(left_id + right_id) % len(patterns)]
        live_registers = {label: live_mode for label in graph if label > 2} if live_mode is not None else {}
        links, actual, names, original, after = probe.restore(graph, exit_block, blocks, live_mode is not None,
                                                             live_registers, pool)
        expected, seen_names = {}, []
        expected_after = original.copy()
        for label in walk_region(0, exit_block, links):
            if label in (0, exit_block):
                continue
            successor_live = None if live_mode is None else tuple(live_registers.get(target, frozenset())
                                                                  for target in graph[label])
            candidates = tuple(candidate for row in blocks[label]
                               for candidate in region_restore_candidates(writes(probe, row), pool, probe.alias_sets,
                                                                          probe.widths, successor_live))
            slots = plan_block_restore_slots(candidates, f"b{label}", probe.names)
            if not slots:
                continue
            seen_names.extend(name for _, name in slots.values())
            first_written = {}
            for written, widest in candidates:
                first_written.setdefault(widest, written)
            totals["widened_alias_slots"] += sum(
                reg == widest and first_written[widest] != widest for widest, (reg, _) in slots.items()
            )
            totals["retained_narrow_slots"] += sum(reg != widest for widest, (reg, _) in slots.items())
            totals["repeated_same_alias_writes"] += len(candidates) - len(set(candidates))
            assert len({register * 37 & 63 for register in slots}) == len(slots)
            ordered = tuple(sorted(slots.items(), key=lambda item: item[0] * 37 & 63))
            expected[label] = tuple((widest, written, slot) for widest, (written, slot) in ordered)
            saves, restores = block_spill_records(tuple((wide, slot) for wide, _, slot in expected[label]))
            expected_after[label] = (*saves, *original[label], *restores)
        assert (actual, names, after) == (expected, tuple(seen_names), expected_after), (
            graph, left_id, right_id, pool, live_mode, actual, expected, names, seen_names, after, expected_after,
        )
        digest.update(json.dumps((actual, names, after), sort_keys=True).encode())
        totals["regions"] += 1
        totals["original_records"] += len(probe.sources)
        totals["written_slot_rows"] += sum(map(len, actual.values()))
        totals["named_slots"] += len(names)
        totals["successor_live_reads"] += len(probe.checks)
        totals["no_spill_regions"] += not names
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
