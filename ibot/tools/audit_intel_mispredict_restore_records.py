"""Replay Intel's placement of the register save and restore records around a block."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.mispredict import ScratchSpill, SpillRecord, block_spill_records, walk_region
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_live_transfer import REGISTER_COUNT
from .audit_intel_mispredict_legality import REGION
from .audit_intel_mispredict_region_entry import EMPTY_KEY, node
from .audit_intel_mispredict_rewrite import CONTEXT
from .audit_intel_mispredict_scratch import EMPTY
from .audit_intel_mispredict_spills import SPILL_RECORD, SpillProbe
from .audit_intel_mispredict_restore_candidates import WORKER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import BUILDER, map_ranges


STAGE, WALK, EMIT = 0x85ECA0, 0x8613B0, 0x85EE20
TOMBSTONE_KEY, TOMBSTONE = 0xFFFFFFFFFFFFE000, 0xFFFE
RANGES = {
    "restore_registers_stage": (STAGE, 0x85F022),
    "visit_interior_nodes_for_restores": (WALK, 0x861908),
    "collect_slot_decisions_boundary": (WORKER, 0x85F2B5),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    native = struct.unpack("<Q", read_rva(image, 0x1D9F0C0 + 16, 8))[0]
    assert native == image.OPTIONAL_HEADER.ImageBase + STAGE
    for site in (0x85EE36, 0x85EE99):
        assert rip_target(instructions[site], 1) == SPILL_RECORD
    for site, mnemonic, operands in (
        (0x85ECFB, "call", "0x8613b0"), (0x85ED07, "jne", "0x85ed15"),
        (0x85EE20, "movzx", "ebp, word ptr [rbx]"), (0x85EE71, "mov", "rdx, qword ptr [r15 + 0x58]"),
        (0x85EED8, "mov", "word ptr [rax + 0x40], 0x101"),
        (0x85EFE8, "call", "0x281290"), (0x85F00E, "call", "0x281290"),
        (0x861687, "call", "0x85f2b0"), (0x86168E, "je", "0x8618d0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, spill_record_vtable=SPILL_RECORD,
                synthetic_inputs=["decoded region and staged code", "per-block spill-map entries and worker results",
                                  "named spill-slot objects and runtime allocation"])


def decode_spill_record(probe, address, table):
    assert probe.allocations[address] == 0x48 and table == SPILL_RECORD
    restore, register, slot, mode = probe.get(address + 0x30, "BxH4xQH")
    assert restore in (0, 1)
    return SpillRecord(ScratchSpill(register, bool(restore), probe.slot_name(slot)), mode)


class RestoreRecordsProbe(SpillProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_write(WORKER, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.collect_slots, begin=WORKER, end=WORKER)
        self.machine.hook_add(UC_HOOK_CODE, self.note_emission, begin=EMIT, end=EMIT)

    def slot(self, name):
        address = self.reserve(0x28)
        self.machine.mem_write(address, name.encode("ascii") + b"\0")
        self.put(address + 0x10, "QQq", len(name), 15, -1)
        return address

    def collect_slots(self, uc, address, size, data):
        context, owner, _, _ = self.arguments()
        region, bc, builder, restore_map = self.get(context, "4Q")
        assert (region, bc, builder) == (REGION, CONTEXT, BUILDER)
        label = self.node_ids[owner]
        self.visits.append(label)
        table, count, tombstones, capacity = self.get(restore_map, "Q3I")
        if table == 0:
            assert count == tombstones == capacity == 0
            capacity = 16
            table = self.reserve(capacity * 32)
            for i in range(capacity):
                self.put(table + i * 32, "Q", EMPTY_KEY)
            self.put(table + 32, "Q", TOMBSTONE_KEY)
            self.put(restore_map, "Q3I", table, 0, 1, capacity)
            self.temporary.add(table)
        rows = self.block_slots[label]
        if label in self.lookup_buckets:
            assert self.get(self.lookup_buckets[label], "Q")[0] == owner
        elif rows or self.empty_row:
            native_capacity = 2 * len(rows) + 2
            entries = self.reserve(native_capacity * 24)
            for i in range(native_capacity):
                self.put(entries + i * 24, "H", EMPTY if i % 2 else TOMBSTONE)
            for i, (register, _, slot) in enumerate(rows):
                narrow = (register + 27) % REGISTER_COUNT
                self.put(entries + (2 * i + 1) * 24, "H6xH6xQ", register, narrow, slot)
            self.temporary.add(entries)
            bucket = (3 + label * 5) & (capacity - 1)
            while self.get(table + bucket * 32, "Q") != (EMPTY_KEY,):
                bucket = (bucket + 1) % capacity
            cell = table + bucket * 32
            self.lookup_buckets[label] = cell
            self.put(cell, "QQIII", owner, entries, len(rows), len(rows) + 1, native_capacity)
            self.put(restore_map + 8, "I", count + 1)
        uc.reg_write(UC_X86_REG_RAX, int(label != self.failure))

    def note_emission(self, uc, address, size, data):
        label = self.node_ids[uc.reg_read(UC_X86_REG_R15)]
        register, = self.get(uc.reg_read(UC_X86_REG_RBX), "H")
        self.emissions.append((label, register))

    def read_record(self, address, kind, table, label):
        if kind == 5:
            return decode_spill_record(self, address, table)
        return super().read_record(address, kind, table, label)

    def restore(self, blocks, assignments, failure, empty_row):
        original = self.stage_blocks(blocks)
        self.block_slots = {label: tuple((reg, name, self.slot(name)) for reg, name in rows)
                            for label, rows in assignments.items()}
        self.failure, self.empty_row = failure, empty_row
        self.visits, self.emissions, self.temporary, self.lookup_buckets = [], [], set(), {}
        saved = set(self.allocations)
        result = self.call(STAGE, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, REGION)), count=75_000)
        assert result in (0, 1)
        after = self.read_blocks(blocks)
        added = {addr for records in after.values() for addr, row in records if isinstance(row, SpillRecord)}
        assert not self.temporary & self.allocations.keys()
        assert self.allocations.keys() == saved | added
        assert all(tuple(pair for pair in after[label] if not isinstance(pair[1], SpillRecord)) == original[label]
                   for label in blocks)
        expected_order = tuple((label, register) for label in sorted(self.lookup_buckets, key=self.lookup_buckets.get)
                               for register, _, _ in self.block_slots[label]) if result else ()
        assert tuple(self.emissions) == expected_order
        return bool(result), tuple(self.visits), {label: tuple(row for _, row in rows) for label, rows in after.items()}


def compare(image):
    probe = RestoreRecordsProbe(image)
    digest = hashlib.sha256()
    totals = dict(regions=0, accepted=0, rejected=0, visits=0, collected_spill_rows=0, emitted_pairs=0,
                  rejected_regions_with_collected_rows=0, empty_inner_tables=0)
    shapes = (
        (((1, 1), ()), {0: 1}),
        (((1, 2), (2,), ()), {0: 2}),
        (((1, 2), (3,), (3,), ()), {0: 3}),
        (((1, 2), (6,), (3, 4), (6,), (6,), (), ()), {0: 6, 2: 6}),
    )
    for (adjacency, postdom), reverse, variant, fail_index, empty_row in product(
        shapes, (False, True), range(5), (None, 0, 1, 3), (False, True),
    ):
        graph = {label: targets[::-1] if reverse else targets for label, targets in enumerate(adjacency)}
        exit_block = postdom[0]
        conditions = {label: (label + 6) % 16 for label in postdom}
        probe.prepare_nested(graph, postdom, conditions, frozenset())
        region = probe.nested()
        assert region.admitted
        probe.prepare_ordering(0, exit_block, (0, *dict(region.members)[0], exit_block), False)
        assert probe.synthesize()[0]
        visits = tuple(label for label in walk_region(0, exit_block, region.links) if label not in (0, exit_block))
        failure = visits[fail_index] if fail_index is not None and fail_index < len(visits) else None
        stop = len(visits) if failure is None else visits.index(failure) + 1
        visits = visits[:stop]
        blocks = {label: tuple(Instruction("NOOP", ordinal, label * 16 + ordinal, ())
                               for ordinal in range((label + variant) % 4)) for label in graph}
        registers = ((), (51,), (119, 53), (56, 54, 60), (126, 51, 53, 56))
        assignments = {label: tuple((register, f"r{label}.{register}")
                                    for register in registers[(label + variant) % len(registers)]) for label in graph}
        actual, visited, rows = probe.restore(blocks, assignments, failure, empty_row)
        expected = blocks.copy()
        if failure is None:
            for label in visits:
                saves, restores = block_spill_records(assignments[label])
                expected[label] = (*saves, *blocks[label], *restores)
        assert (actual, visited, rows) == (failure is None, visits, expected)
        collected = sum(len(assignments[label]) for label in visits)
        totals["regions"] += 1
        totals["accepted" if actual else "rejected"] += 1
        totals["visits"] += len(visits)
        totals["collected_spill_rows"] += collected
        totals["emitted_pairs"] += collected if actual else 0
        totals["rejected_regions_with_collected_rows"] += not actual and collected > 0
        totals["empty_inner_tables"] += sum(empty_row and not assignments[label] for label in visits)
        digest.update(json.dumps((actual, visited, rows)).encode())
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
