"""Replay Intel's native CFG binding on the packaged routines' recorded unknown indirect jumps."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from ibot.reference.indirect_edges import bind_unknown_jump_edges
from .audit_intel_decoded_jump_labels import BIND, BOUND
from .audit_intel_decoded_jump_tables import DecodedJumpTables
from .audit_intel_external_reference_validation import OPTIONS
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_packaged_absolute_tables import ROUTINES, SECOND_BASE, source_tables
from .audit_intel_packaged_unknown_jumps import FunctionJumpSet, OWNER, WALK_SP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


GATE, OUTER, TARGET, APPEND, FINISHED = 0x2A4797, 0x2A47D0, 0x2A47F0, 0x2A4861, 0x2A4919
_, STRICT, OPTION_INIT, DEFAULT_STORE, OPTION_NAME = next(option for option in OPTIONS if option[0] == "strict")
COOKIE, CHECK_COOKIE = 0x215BEC0, 0x3BAB10
CANDIDATES, TABLE_INDEX, PAIR_DATA = 0x6100000, 0x6110000, 0x6120000
RETURN = 0x6150000
RANGES = {
    "identify_strict_option_and_default": (OPTION_INIT, OPTION_NAME + 7),
    "enter_bind_and_check_table_index": (BIND, 0x2A41E2),
    "test_registered_jump_vector": (0x2A44DF, 0x2A44FD),
    "finish_table_vector_and_bind_unknown_jumps": (BOUND, 0x2A4944),
    "swap_and_release_pairs": (0x2968A0, 0x296A42),
    "return_check": (CHECK_COOKIE, 0x3BAB2E),
}


def observe(dll, image):
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert rip_target(instructions[DEFAULT_STORE], 0) == rip_target(instructions[GATE], 0) == STRICT
    assert instructions[DEFAULT_STORE].operands[1].imm == 0 and image.get_string_at_rva(rip_target(instructions[OPTION_NAME], 1)) == b"strict"
    for pc, mnemonic, operand in ((0x2A41DC, "jne", "0x2a44df"), (0x2A44F7, "je", hex(BOUND)), (0x2A479E, "je", hex(FINISHED)),
                                  (0x2A47AC, "je", hex(FINISHED)), (0x2A47F4, "cmp", "rcx, qword ptr [r15 + 0x68]"),
                                  (0x2A47F8, "je", "0x2a4864"), (APPEND, "inc", "dword ptr [rsi + 8]")):
        assert (instructions[pc].mnemonic, instructions[pc].op_str) == (mnemonic, operand)
    assert rip_target(instructions[0x2A41BC], 1) == rip_target(instructions[CHECK_COOKIE], 1) == COOKIE
    return ranges


class UnknownEdgeBinding:
    def __init__(self, image, jumps):
        self.jumps = jumps
        self.probe, self.machine = jumps.probe, jumps.machine
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((COOKIE, COOKIE + 8),), UC_PROT_READ, reuse_pages=True)
        if not any(start <= STRICT <= end for start, end, _ in self.machine.mem_regions()):
            self.machine.mem_map(STRICT & -4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(CANDIDATES, RETURN + 4096 - CANDIDATES, UC_PROT_READ | UC_PROT_WRITE)
        for pc in (GATE, OUTER, TARGET, APPEND, FINISHED):
            self.machine.hook_add(UC_HOOK_CODE, self.count_event, begin=pc, end=pc)

    def count_event(self, machine, address, size, data):
        self.visits[address] += 1

    def run_binding(self, candidates, existing, mode, reserve):
        """Run the original method on the current owner's jump set and read its pair vector."""
        p = self.probe
        candidates = set(candidates)
        put_address_tree(p, CANDIDATES, ((target, 0) for target in candidates))
        p.put(OWNER + 0xC0, "2Q", CANDIDATES, len(candidates))
        put_address_tree(p, TABLE_INDEX, ())
        p.put(OWNER + 0x3A8, "2Q", TABLE_INDEX, 0)
        p.put(OWNER + 0x3B8, "Q2I", OWNER + 0x3C8, 0, 1)
        prefix = b"".join(struct.pack("<2I", *pair) for pair in existing)
        if reserve:
            assert len(existing) < reserve and PAIR_DATA + 8 * reserve < RETURN
            storage, capacity = PAIR_DATA, reserve
        else:
            capacity = len(existing)
            storage = p.reserve(len(prefix)) if prefix else OWNER + 0x2D0
        p.put(OWNER + 0x2C0, "Q2I", storage, len(existing), capacity)
        if capacity:
            self.machine.mem_write(storage, prefix + b"\xa5" * (capacity * 8 - len(prefix)))
        p.put(STRICT, "B", 0xA5)
        self.machine.emu_start(DEFAULT_STORE, DEFAULT_STORE + 7, count=1)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == DEFAULT_STORE + 7 and p.get(STRICT, "B") == (0,)
        if mode == "strict enabled":
            p.put(STRICT, "B", 1)
        else:
            assert mode == "constructor default"
        self.visits = dict.fromkeys((GATE, OUTER, TARGET, APPEND, FINISHED), 0)
        entry_sp = WALK_SP + 8
        p.put(entry_sp, "Q", RETURN)
        self.machine.reg_write(x86.UC_X86_REG_RSP, entry_sp)
        self.machine.reg_write(x86.UC_X86_REG_RCX, OWNER)
        self.machine.emu_start(BIND, RETURN, count=2_000_000)
        assert self.machine.reg_read(x86.UC_X86_REG_RIP) == RETURN and self.machine.reg_read(x86.UC_X86_REG_RSP) == entry_sp + 8
        final_storage, count, final_capacity = p.get(OWNER + 0x2C0, "Q2I")
        assert len(existing) <= count <= final_capacity
        if reserve:
            assert (final_storage, final_capacity) == (storage, capacity)
            assert self.machine.mem_read(storage + count * 8, (capacity - count) * 8) == b"\xa5" * ((capacity - count) * 8)
        elif final_capacity:
            assert p.allocations[final_storage] >= 8 * final_capacity
        data = bytes(self.machine.mem_read(final_storage, count * 8))
        assert data.startswith(prefix)
        return tuple(struct.iter_unpack("<2I", data)), final_capacity

    def bind(self, tables, start, end, mode, include_candidates):
        p = self.probe
        jumps = self.jumps.offsets()
        by_site = {jump - start: {pc - start for pc in t.targets} for t in tables for _, jump in t.references}
        assert set(jumps) == by_site.keys()
        all_targets = sorted(set.union(*by_site.values()))
        assert all(0 <= target < end - start for target in all_targets)
        candidates = [*all_targets, end - start] if include_candidates else []
        prefix = ((0, jumps[0]),)
        vector, _ = self.run_binding(candidates, prefix, mode, 3 + len(jumps) * len(all_targets))
        assert vector == bind_unknown_jump_edges(prefix, jumps, candidates, end - start, strict=mode == "strict enabled")
        active = mode == "strict enabled" and include_candidates
        actual = vector[len(prefix):]
        assert self.visits == {GATE: 1, OUTER: len(jumps) if active else 0, TARGET: len(jumps) * len(candidates) if active else 0,
                               APPEND: len(actual), FINISHED: 1}
        assert self.jumps.offsets() == jumps and p.get(OWNER + 0xF8, "B") == (1,) and p.get(OWNER + 0x3B0, "Q") == (0,)
        return dict(mode=mode, supplied_targets=len(candidates), source_jumps=len(jumps), candidate_visits=self.visits[TARGET],
                    edges_appended=len(actual), pairs_outside_source_jumps_table=sum(target not in by_site[site] for site, target in actual),
                    appended_pairs_sha256=hashlib.sha256(b"".join(struct.pack("<2I", *pair) for pair in actual)).hexdigest(),
                    first_pairs=actual[:3], last_pairs=actual[-3:])


def audit(dll):
    digest = hashlib.sha256(dll.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(str(dll), fast_load=True)
    ranges = observe(dll, image)
    source, _, tables, _ = source_tables(dll, image)
    jumps = FunctionJumpSet(image, DecodedJumpTables(image))
    binder = UnknownEdgeBinding(image, jumps)
    results = []
    for base in (image.OPTIONAL_HEADER.ImageBase, SECOND_BASE):
        for name, (start, end) in ROUTINES.items():
            group = [t for t in tables if t.owner == name and t.references]
            jumps.begin(base, name, True)
            for pc in sorted(jump for t in group for _, jump in t.references):
                jumps.visit(image, source, base, name, pc, True)
            for mode in ("constructor default", "strict enabled"):
                for candidates in (False, True):
                    result = binder.bind(group, start, end, mode, candidates)
                    results.append(dict(owner=name, image_base=base, **result))
    return dict(sha256=digest, ranges=ranges, results=results, total_pairs=sum(r["edges_appended"] for r in results),
                fixtures=["original disassembler produced all per-function unknown jump offsets in the same buffer read by the binder",
                          "supplied candidate target offsets from all referenced absolute tables plus the function end, or an empty set",
                          "registered table index and jump-to-table vector initially empty; seeded one existing CFG edge and reserved output capacity",
                          "constructor default store or explicit strict option; original full binding method executed from entry to return"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
