"""Replay register writes and successor liveness in Intel's restore-register pass."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_R15, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP,
)

from ibot.reference.mispredict import TEMPORARY_GPR_CANDIDATES, region_restore_candidates
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_icp_live_transfer import words
from .audit_intel_mispredict_legality import REGION
from .audit_intel_mispredict_memory_gep import COPIED_VTABLE
from .audit_intel_mispredict_region_entry import OWNER, block, node
from .audit_intel_mispredict_rewrite import CONTEXT, FUNCTION
from .audit_intel_mispredict_scratch import LIVE, POOL_BITS
from .audit_intel_mispredict_spill_exclusions import ColdSpillProbe, descriptor_registers
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import BUILDER, DESCRIPTORS, map_ranges


WORKER, SOURCE_ROW, CANDIDATE, NEXT = 0x85F2B0, 0x85F368, 0x85F880, 0x8603EE
DOMINATES, DOM_NODE = 0x8321D0, 0x292080
CONTEXT_DATA = REGION + 0x1100
RANGES = {
    "select_and_restore_registers_in_block": (WORKER, 0x8604B8),
    "intersect_dead_registers_at_successor": (0x8604D0, 0x86066A),
    "query_successor_dominance": (DOMINATES, 0x832403),
    "look_up_dominator_node": (DOM_NODE, 0x292104),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x85F33F, "cmp", "dword ptr [rax + 0x20], 0"), (0x85F35A, "cmp", "dword ptr [rax + 0x20], 1"),
        (0x85F3D1, "movzx", "eax, byte ptr [rdx + 9]"), (0x85F433, "movzx", "r10d, byte ptr [rax + 4]"),
        (0x85F51D, "call", "qword ptr [rax + 0x608]"), (0x85F69A, "and", "qword ptr [rcx], rax"),
        (0x85F753, "call", "0x8604d0"), (0x85F761, "call", "0x8604d0"),
        (0x85F84B, "call", "qword ptr [rax + 0x668]"), (0x85F87A, "jb", "0x8603ee"),
        (0x860554, "call", "0x8321d0"), (0x860563, "jne", "0x86063a"),
        (0x8605DD, "call", "0x35d8e0"), (0x860623, "call", "0x390bd0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, candidate_handoff=CANDIDATE, resume_at_next_register=NEXT,
                synthetic_inputs=["decoded region and instruction records", "dominator tree and cached live masks",
                                  "spill candidate pool, record emission boundary and runtime allocation"])


class RestoreCandidateProbe(ColdSpillProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(CONTEXT_DATA, "4Q", REGION, CONTEXT, BUILDER, 0)
        self.source_hook = self.machine.hook_add(UC_HOOK_CODE, self.note_source, begin=SOURCE_ROW, end=SOURCE_ROW)
        self.candidate_hook = self.machine.hook_add(UC_HOOK_CODE, self.note_candidate, begin=CANDIDATE, end=CANDIDATE)

    def note_source(self, uc, address, size, data):
        pointer = uc.reg_read(UC_X86_REG_RDI)
        assert pointer in self.instruction_ids and self.instruction_ids[pointer][0] == 2
        self.current = self.instruction_ids[pointer][1]
        self.rows_visited.append(self.current)

    def note_candidate(self, uc, address, size, data):
        register = uc.reg_read(UC_X86_REG_R15) & 0xFFFF
        widest = uc.reg_read(UC_X86_REG_R12) & 0xFFFF
        self.candidates.append((self.current, register, widest))
        uc.reg_write(UC_X86_REG_RIP, NEXT)

    def seed_dominance(self, graph, skipped):
        tree = self.reserve(0x80)
        records = {label: self.reserve(0x60) for label in graph}
        self.put(FUNCTION + 0xB0, "Q", tree)
        self.seed_map(tree + 0x18, tuple((block(label), record) for label, record in records.items()), 16)
        self.put(tree + 0x40, "B", 1)
        for label, address in records.items():
            self.put(address, "QQI", block(label), records[2] if label in skipped else 0, 2 if label == 2 else 3)
            self.put(address + 0x48, "2I", 10 + label * 4, 12 + label * 4)

    def copy_source_record(self, address):
        previous, following = self.get(address + 8, "2Q")
        source, = self.get(address + 0x30, "Q")
        copy = self.reserve(0x50)
        self.put(copy, "3Q", COPIED_VTABLE, previous, following)
        self.put(copy + 0x20, "I4xQ", 1, node(2))
        self.machine.mem_write(copy + 0x30, bytes(self.machine.mem_read(source, 0x20)))
        self.put(previous + 8, "Q", copy + 8)
        self.put(following, "Q", copy + 8)
        self.instruction_ids[copy + 0x30] = self.instruction_ids[source]
        self.allocations.pop(address)

    def choose(self, graph, rows, masks, pool, skipped, empty, respect_liveness, record_kind):
        postdom = {0: 6, 2: 6}
        self.prepare_nested(graph, postdom, {0: 3, 2: 4}, frozenset())
        region = self.nested()
        assert region.admitted
        self.prepare_ordering(0, 6, (0, *dict(region.members)[0], 6), False)
        assert self.synthesize()[0]
        blocks = {label: rows for label in graph}
        self.stage_blocks(blocks)
        self.instruction_ids = self.move_ids.copy()
        live_masks = {(label, position): masks.get(label, frozenset())
                      for label in graph for position in (-1, 0, 1)}
        self.seed_liveness(tuple(graph), live_masks, empty)
        if record_kind == "move":
            self.convert(blocks, 6, False)
        elif record_kind == "copy":
            for address, _ in self.read_blocks(blocks)[2]:
                self.copy_source_record(address)
        self.seed_dominance(graph, skipped)
        self.write_mask(OWNER + 0x180, POOL_BITS, words(pool))
        self.put(LIVE, "B", respect_liveness)
        self.rows_visited, self.candidates, self.checks = [], [], []
        previous = self.allocations.copy()
        result = self.call(WORKER, ((UC_X86_REG_RCX, CONTEXT_DATA), (UC_X86_REG_RDX, node(2))), count=90_000)
        assert result & 255 == 1 and self.allocations == previous
        return tuple(self.candidates), tuple(self.checks), tuple(self.rows_visited)


def writes(probe, row):
    opcode = probe.opcodes[row.opcode]
    descriptor = read_rva(probe.image, DESCRIPTORS - opcode * 32, 32)
    implicit = descriptor_registers(probe.image, opcode)
    return (*implicit[descriptor[8]:], *(value for _, value in row.operands[:descriptor[4]]))


def compare(image):
    probe = RestoreCandidateProbe(image)
    digest = hashlib.sha256()
    totals = dict(regions=0, selected_register_writes=0, checked_records=0, successor_live_reads=0,
                  copied_records=0, staged_move_skips=0, cases_with_no_restore=0)
    rax, rcx, rdx, r8, eax = ((REGISTER, i) for i in (51, 54, 56, 119, 22))
    address = (rcx, (IMMEDIATE, 4), (REGISTER, 0), (IMMEDIATE, -24), (REGISTER, 0))
    patterns = (
        (("NOOP", ()), ("LAHF", ())), (("ADD64rr", (rax, rax, rcx)), ("MUL64r", (r8,))),
        (("XOR32rr", (eax, eax, eax)), ("LEAVE64", ())), (("MOV64rr", (r8, rdx)), ("CQO", ())),
        (("MOV64rm", (rax, *address)), ("MOV64mr", (*address, rdx))),
        (("MOV32rr", (eax, eax)), ("MOV16rr", ((REGISTER, 6), (REGISTER, 6)))),
    )
    pools = (frozenset(), frozenset((51, 52, 56, 61)), TEMPORARY_GPR_CANDIDATES | {28, 61})
    masks = (frozenset(), frozenset((51, 52, 56, 119)), TEMPORARY_GPR_CANDIDATES)
    for pattern, pool, first_mask, second_mask, skipped, reverse, record_kind in product(
        patterns, pools, masks, masks, ((), (3,), (4,), (3, 4), None), (False, True), ("original", "copy", "move"),
    ):
        graph = {0: (1, 2), 1: (6,), 2: (4, 3) if reverse else (3, 4), 3: (6,), 4: (6,), 5: (), 6: ()}
        rows = tuple(Instruction(name, index, 0x100 + index, operands) for index, (name, operands) in enumerate(pattern))
        register_masks = {3: first_mask, 4: second_mask}
        empty = {4} if reverse else set()
        visited = () if skipped is None else tuple(label for label in graph[2] if label not in skipped)
        incoming_live = None if skipped is None else tuple(register_masks[label] for label in visited)
        prepared = tuple((index, row) for index, row in enumerate(rows)
                         if record_kind != "move" or row.opcode not in ("MOV64rr", "MOV32rr", "MOV16rr", "LEAVE64"))
        expected = tuple((index, written, widest) for index, row in prepared
                         for written, widest in region_restore_candidates(writes(probe, row), pool, probe.alias_sets,
                                                                          probe.widths, incoming_live))
        expected_reads = tuple((label, -1 if label in empty else 0) for _ in prepared for label in visited)
        actual = probe.choose(graph, rows, register_masks, pool, skipped or (), empty, skipped is not None, record_kind)
        assert actual == (expected, expected_reads, tuple(index for index, _ in prepared)), (
            pattern, pool, register_masks, skipped, reverse, record_kind, actual, expected, expected_reads,
        )
        digest.update(json.dumps(actual).encode())
        totals["regions"] += 1
        totals["selected_register_writes"] += len(actual[0])
        totals["checked_records"] += len(actual[2])
        totals["successor_live_reads"] += len(actual[1])
        totals["copied_records"] += len(actual[2]) if record_kind == "copy" else 0
        totals["staged_move_skips"] += len(rows) - len(prepared)
        totals["cases_with_no_restore"] += not actual[0]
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
