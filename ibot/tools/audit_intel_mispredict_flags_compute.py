"""Replay the full native AddComputeEFLAGS stage and scratch selection."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP

from ibot.reference.mispredict import (
    FlagsComputation, TEMPORARY_GPR_CANDIDATES, choose_flags_scratch_registers, scratch_spill_records, walk_region,
)
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_live_transfer import words
from .audit_intel_mispredict_legality import REGION
from .audit_intel_mispredict_linear_order import EPILOGUE, PROLOGUE
from .audit_intel_mispredict_memory_gep import REMAP
from .audit_intel_mispredict_region_entry import OWNER, node
from .audit_intel_mispredict_restore_slots import RANGES as NAME_RANGES
from .audit_intel_mispredict_scratch import EMPTY, FRAME_REGISTER, LIVE, POOL_BITS, TEMP_LIVE
from .audit_intel_mispredict_spill_exclusions import ColdSpillProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


STAGE, PREPEND, WALK = 0x856090, 0x8560B0, 0x856CE0
FLAGS_VTABLE, SUFFIX = 0x1D9EF88, b".eflags"
SCRATCH_CALLS = (0x856160, 0x856234)
SCRATCH_RETURNS = (0x856165, 0x856239)
RANGES = {
    "add_compute_eflags_stage": (STAGE, 0x8560A3),
    "prepend_flag_computation": (PREPEND, 0x856410),
    "walk_region_for_flag_computation": (WALK, 0x857256),
    "initialize_scratch_exclusion_set": (0x855F00, 0x855FD8),
    "append_owned_flag_slot": (0x85D930, 0x85DA78),
    **{key: NAME_RANGES[key] for key in ("get_region_node_name", "copy_region_node_name", "append_to_region_slot_name")},
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    assert int.from_bytes(read_rva(image, 0x1D9EFA8 + 16, 8), "little") == base + STAGE
    assert rip_target(instructions[0x85611F], 1) == FLAGS_VTABLE
    assert image.get_string_at_rva(rip_target(instructions[0x856295], 1)) == SUFFIX
    for site, mnemonic, operands in (
        (0x85609E, "jmp", "0x856ce0"), (0x856FC9, "call", "0x8560b0"),
        (0x856160, "call", "0x8591a0"), (0x856234, "call", "0x8591a0"),
        (0x8562F2, "call", "0x85d930"), (0x856385, "mov", "qword ptr [rsi + 0xb8], rbx"),
        (0x85638F, "mov", "rdx, qword ptr [rsi + 0x58]"),
        (0x85DA11, "lea", "rcx, [rsi + 0x28]"), (0x85DA1A, "call", "0x85df50"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, record_vtable=FLAGS_VTABLE, name_suffix=SUFFIX.decode(),
                synthetic_inputs=["decoded region, instruction records and cached live masks",
                                  "block names, spill pool, and runtime allocation"])


class FlagsComputationProbe(ColdSpillProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1F06B10, 0x1F06B18),), UC_PROT_READ, reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.note_block, begin=PREPEND, end=PREPEND)
        for call, resume in zip(SCRATCH_CALLS, SCRATCH_RETURNS, strict=True):
            self.machine.hook_add(UC_HOOK_CODE, self.note_request, begin=call, end=call)
            self.machine.hook_add(UC_HOOK_CODE, self.note_result, begin=resume, end=resume)

    def note_block(self, uc, address, size, data):
        self.visits.append(self.node_ids[uc.reg_read(UC_X86_REG_RDX)])

    def note_request(self, uc, address, size, data):
        region, result, target, position = self.arguments()
        assert region == REGION
        exclusion_set, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x20, "Q")
        table, size, tombstones, capacity = self.get(exclusion_set, "Q3I")
        exclusions = tuple(reg for reg in self.get(table, f"{capacity}H") if reg != EMPTY)
        assert len(exclusions) == size and tombstones == 0
        label = self.node_ids[target]
        self.requests.append((label, self.instruction_ids[position][1] if position else -1, exclusions))
        self.scratch_result = result
        self.return_sites.clear()

    def note_result(self, uc, address, size, data):
        result = uc.reg_read(UC_X86_REG_RAX)
        assert result == self.scratch_result
        register, found = self.get(result, "HB")
        assert found in (0, 1) and found == len(self.return_sites)
        self.choices.append((register if found else None, bool(found and self.return_sites[0] != 0x8594D7)))

    def read_record(self, address, kind, table, label):
        if kind != 6:
            return super().read_record(address, kind, table, label)
        assert table == FLAGS_VTABLE and self.allocations[address] == 0x48
        compute, first, second, slot, source = self.get(address + 0x30, "BxHH2xQQ")
        assert compute == 1 and not source
        assert self.get(node(label) + 0xB8, "Q") == (slot,)
        return FlagsComputation(first, second, self.slot_name(slot))

    def prepare_flag_region(self, graph, postdom, blocks, masks, pool, excluded, use_live):
        self.prepare_nested(graph, postdom, {label: (label + 5) % 16 for label in postdom}, frozenset())
        region = self.nested()
        assert region.admitted
        self.prepare_ordering(0, postdom[0], (0, *dict(region.members)[0], postdom[0]), False)
        accepted, order, _, _ = self.synthesize()
        assert accepted
        self.prepare_stage_data(blocks, masks, pool, excluded, use_live)
        return region.links, order

    def prepare_stage_data(self, blocks, masks, pool, excluded, use_live):
        self.stage_blocks(blocks)
        self.instruction_ids = self.move_ids
        sizes = {label: len(rows) for label, rows in blocks.items()}
        self.seed_liveness(tuple(blocks), masks, {label for label, size in sizes.items() if not size}, sizes)
        self.write_mask(OWNER + 0x180, POOL_BITS, words(pool))
        self.put(LIVE, "B", use_live)
        self.put(TEMP_LIVE, "B", use_live)
        self.seed_register_set(REGION, excluded, 2)
        self.seed_register_set(REGION + 0x18, (), 16)
        self.put(REGION + 0x70, "Q", REMAP)
        self.machine.mem_write(REMAP, bytes(0x48))
        self.put(REMAP + 8, "QII", REMAP + 0x18, 0, 2)
        self.put(REMAP + 0x28, "QII", REMAP + 0x38, 0, 2)
        for label in blocks:
            name = f"b{label}".encode("ascii")
            self.machine.mem_write(node(label) + 0x20, name + b"\0")
            self.put(node(label) + 0x30, "2Q", len(name), 15)
        for boundary in (PROLOGUE, EPILOGUE):
            sentinel = boundary + 0x50
            self.put(sentinel, "2Q", sentinel, sentinel)
        self.fresh = 0
        self.visits, self.requests, self.choices, self.checks, self.collected = [], [], [], [], []

    def flag_slots(self):
        vector, count, capacity = self.get(REMAP + 0x28, "QII")
        assert count <= capacity
        return tuple(self.slot_name(slot) for slot in self.get(vector, f"{count}Q"))

    def compute(self, blocks):
        result = self.call(STAGE, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, REGION)), count=250_000)
        assert result in (0, 1)
        return bool(result), self.read_blocks(blocks), self.flag_slots(), self.snapshot()


def compare(image):
    probe = FlagsComputationProbe(image)
    digest = hashlib.sha256()
    totals = dict(regions=0, accepted=0, rejected=0, rejected_after_flags=0, scratch_requests=0, scratch_misses=0,
                  empty_block_requests=0, flag_records=0, new_spill_slots=0, reused_spill_slots=0)
    nop = Instruction("NOOP", 0, 1, ())
    all_gprs = TEMPORARY_GPR_CANDIDATES
    shapes = (
        (((1, 2), (3,), (3,), ()), {0: 3}),
        (((1, 2), (6,), (3, 4), (6,), (6,), (), ()), {0: 6, 2: 6}),
    )
    pools = (frozenset(), frozenset((51,)), frozenset((51, 54)), frozenset((53, 54, 119, 120)))
    masks = (frozenset(), all_gprs - {54, 119}, all_gprs, all_gprs - {120}, frozenset((51, 53, 55, 56)))
    for (adjacency, postdom), reverse, empty_mode, pool, mask_index, use_live in product(
        shapes, (False, True), range(3), pools, range(len(masks)), (False, True),
    ):
        graph = {label: successors[::-1] if reverse else successors for label, successors in enumerate(adjacency)}
        end = postdom[0]
        empty = (set(), {2}, set(graph) - {0, end})[empty_mode]
        blocks = {label: () if label in empty else (nop, nop) for label in graph}
        live = {(label, index): masks[mask_index if index == -1 else (mask_index + label) % len(masks)]
                for label in blocks for index in (-1, 0, 1)}
        excluded = frozenset((FRAME_REGISTER,))
        links, order = probe.prepare_flag_region(graph, postdom, blocks, live, pool, excluded, use_live)
        original = probe.read_blocks(blocks)
        result, after, actual_names, spill_bank = probe.compute(blocks)
        spanning = frozenset().union(*(live[label, pos] for label in order for pos in (-1, -1 if label in empty else 0)))
        names, visits, requests, choices, saves, restores = [], [], [], [], [], []
        records = {}
        accepted = True
        for label in walk_region(0, end, links):
            if label in (0, end):
                continue
            visits.append(label)
            position = -1 if label in empty else 0
            pair = choose_flags_scratch_registers(live[label, position], spanning, pool, excluded,
                                                   probe.frame_aliases, use_liveness=use_live)
            first, second = (reg for reg, _ in pair)
            requests.extend(((label, position, ()), (label, position, (0 if first is None else first,))))
            choices.extend(pair)
            for register, spilled in pair:
                if spilled:
                    save, restore = scratch_spill_records(register, probe.names[register])
                    if save not in saves:
                        saves.append(save)
                        restores.insert(0, restore)
                    else:
                        totals["reused_spill_slots"] += 1
            if first is None or second is None:
                accepted = False
                break
            names.append(f"b{label}.eflags")
            records[label] = FlagsComputation(first, second, names[-1])
        predicted_bank = tuple(save.slot for save in saves), tuple(saves), tuple(restores)
        observed_records = {label: rows[0][1] for label, rows in after.items()
                            if rows and isinstance(rows[0][1], FlagsComputation)}
        assert all(after[label][int(label in observed_records):] == rows for label, rows in original.items())
        expected = (accepted, visits, requests, choices, tuple(names), records, predicted_bank)
        observed = (result, probe.visits, probe.requests, probe.choices, actual_names, observed_records, spill_bank)
        assert observed == expected, (graph, empty_mode, pool, mask_index, use_live, observed, expected)
        assert probe.fresh == len(saves) and not probe.collected
        digest.update(json.dumps(observed, sort_keys=True).encode())
        totals["regions"] += 1
        totals["accepted" if result else "rejected"] += 1
        totals["rejected_after_flags"] += not result and bool(names)
        totals["scratch_requests"] += len(requests)
        totals["scratch_misses"] += sum(register is None for register, _ in choices)
        totals["empty_block_requests"] += sum(position == -1 for _, position, _ in requests)
        totals["flag_records"] += len(names)
        totals["new_spill_slots"] += len(saves)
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
