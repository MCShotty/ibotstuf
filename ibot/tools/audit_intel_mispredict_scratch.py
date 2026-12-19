"""Replay the native liveness-based scratch choice and cached spill fallback."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.mispredict import TEMPORARY_GPR_CANDIDATES, select_region_scratch_register
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, RSP
from .audit_intel_icp_live_state import STATE_TAG
from .audit_intel_icp_live_transfer import REGISTER_COUNT, WORD_COUNT, words
from .audit_intel_mispredict_legality import ALIASES, ANALYSIS, REGION
from .audit_intel_mispredict_memory_gep import MemoryGepProbe, SCRATCH
from .audit_intel_mispredict_region_entry import OWNER, block, node
from .audit_intel_mispredict_rewrite import CONTEXT
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import VTABLE, map_ranges


LIVE, TEMP_LIVE, LOWEST_GPR = 0x222A3C8, 0x2229CC8, 0x85A160
MRI, POOL_BITS, FRAME_BITS, RESULT, EXCLUSIONS = (REGION + offset for offset in (0x1D00, 0x1E00, 0x1E80, 0x1F00, 0x1F10))
FRAME_REGISTER, EMPTY = 52, 0xFFFF
OPTIONS = ((0x233818, 0x2337D8, LIVE, "ibt-mispredict-opt-use-reg-liveness"),
           (0x233058, 0x233018, TEMP_LIVE, "ibt-mispredict-opt-use-reg-liveness-for-temps"))
METHODS = {0x638: 0x39FCE0, 0x540: 0x3A1060, 0x608: 0x30EF10}
RANGES = {
    "select_scratch_with_liveness_and_spill_fallback": (SCRATCH, 0x859B52),
    "choose_lowest_dead_general_register": (LOWEST_GPR, 0x85A6D8),
    "x86_64_general_register_mask": (0x39FCE0, 0x39FFB6),
    "resize_register_mask": (0x30DE80, 0x30DF06),
    "combine_live_masks": (0x30E0B0, 0x30E21D),
    "negate_live_mask": (0x352670, 0x352719),
    "scan_register_mask": (0x30DFE0, 0x30E0A3),
    "init_register_set": (0x857E40, 0x857F08),
    "allocate_register_set": (0x857F10, 0x857F49),
    "probe_register_set": (0x379AE0, 0x379B96),
    "insert_excluded_register": (0x85B4D0, 0x85B579),
    "grow_register_set": (0x311170, 0x311341),
    "initialize_liveness_option": (0x233750, 0x23385B),
    "initialize_temporary_liveness_option": (0x232F90, 0x23309B),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for slot, target in METHODS.items():
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8)) == (base + target,)
    options = []
    for store, name_site, target, name in OPTIONS:
        inst = instructions[store]
        assert inst.mnemonic == "mov" and inst.operands[1].imm == 1 and rip_target(inst, 0) == target
        assert image.get_string_at_rva(rip_target(instructions[name_site], 1)).decode() == name
        options.append(dict(name=name, default=True, value_rva=target))
    for site, mnemonic, operands in (
        (0x8592F2, "call", "0x35d8e0"), (0x859329, "call", "0x35d8e0"), (0x859335, "call", "0x30e0b0"),
        (0x859395, "call", "0x390bd0"), (0x859464, "call", "0x85b4d0"), (0x8594B5, "call", "0x85a160"),
        (0x85A1E0, "call", "0x352670"), (0x85A229, "call", "qword ptr [rax + 0x638]"),
        (0x85A24F, "call", "qword ptr [rbx + 0x608]"), (0x85A524, "bsf", "rcx, r8"),
        (0x8598C9, "movzx", "r8d, word ptr [r9 + rax*8]"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    names, uses, _ = decode_aliases(image)
    return dict(ranges=ranges, options=options, gpr_candidates=[names[i] for i in sorted(TEMPORARY_GPR_CANDIDATES)],
                frame_aliases=[names[i] for i in sorted(uses[FRAME_REGISTER])],
                synthetic_inputs=["decoded region and cached live-register masks", "spill candidates and existing spill slots",
                                  "per-request excluded registers and runtime allocation"])


class ScratchProbe(MemoryGepProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.hook_del(self.scratch_hook)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1902F90, 0x1902FA0),), UC_PROT_READ, reuse_pages=True)
        for slot, target in METHODS.items():
            self.put(VTABLE + slot, "Q", target)
        page = TEMP_LIVE & -0x1000
        if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for store, _, target, _ in OPTIONS:
            self.put(target, "B", 0)
            self.machine.emu_start(store, store + 7, count=2)
            assert self.get(target, "B") == (1,)
        self.put(CONTEXT + 0x3F0, "Q", MRI)
        self.put(MRI + 8, "I", REGISTER_COUNT)
        self.put(ANALYSIS + 0x88, "H", REGISTER_COUNT)
        _, aliases, _ = decode_aliases(image)
        self.frame_aliases = frozenset(aliases[FRAME_REGISTER])
        self.write_mask(ALIASES + 72 * FRAME_REGISTER, FRAME_BITS, words(self.frame_aliases))
        self.return_sites = []
        for address in (0x8594D7, 0x859901, 0x859B41):
            self.machine.hook_add(UC_HOOK_CODE, self.mark_return_path, begin=address, end=address)

    def allocate_set(self, uc, address, size, data):
        length, alignment, _, _ = self.arguments()
        if alignment == 8:
            super().allocate_set(uc, address, size, data)
        else:
            assert alignment == 2 and 0 < length < 0x1000 and length % 2 == 0
            self.allocate(uc, address, size, data)

    def record_lookup(self, uc, address, size, data):
        analysis, _, position, _ = self.arguments()
        tag, key = self.get(position, "B7xQ")
        assert analysis == ANALYSIS and tag in (0, 1)
        self.checks.append(self.instruction_ids[key] if tag else (self.block_ids[key], -1))

    def mark_return_path(self, uc, address, size, data):
        self.return_sites.append(address)

    def seed_register_set(self, header, registers, width):
        if not registers:
            self.put(header, "Q3I", 0, 0, 0, 0)
            return
        capacity = 1 << (2 * len(registers) - 1).bit_length()
        pointer = self.reserve(capacity * width)
        self.put(header, "Q3I", pointer, len(registers), 0, capacity)
        for index in range(capacity):
            self.put(pointer + width * index, "H", EMPTY)
        for register in sorted(registers):
            i = register * 37 & (capacity - 1)
            step = 1
            while self.get(pointer + width * i, "H")[0] != EMPTY:
                i = (i + step) & (capacity - 1)
                step += 1
            self.put(pointer + width * i, "H", register)

    def seed_liveness(self, labels, masks, empty, row_counts=None):
        block_states = self.seed_block_state_cells(labels)
        rows = []
        for label in labels:
            self.put(node(label) + 0x40, "Q", OWNER)
            first, = self.get(block(label), "Q")
            if label in empty:
                self.put(block(label) + 8, "Q", first)
            end_state = block_states[label]
            buffer = self.reserve(WORD_COUNT * 8)
            mask = words(masks[label, -1])
            self.write_mask(end_state, buffer, mask)
            rows.append((buffer, mask))
            if label in empty:
                continue
            for ordinal in range(2 if row_counts is None else row_counts[label]):
                pointer = first + ordinal * 32
                owner = self.reserve(0x50)
                buffer = self.reserve(WORD_COUNT * 8)
                mask = words(masks[label, ordinal])
                self.write_mask(owner + 8, buffer, mask)
                opcode, flags, location = self.get(pointer, "IIQ")
                operands = self.instruction(pointer)[3] + ((MARKER, 0), (IMMEDIATE, (STATE_TAG << 56) | owner))
                self.put_instruction(pointer, self.reserve(16 * len(operands)), opcode, flags, location, operands)
                rows.append((buffer, mask))
        return rows

    def select(self, label, ordinal, use_live, use_temp_live, excluded, spill_excluded, pool):
        self.put(LIVE, "B", use_live)
        self.put(TEMP_LIVE, "B", use_temp_live)
        self.write_mask(OWNER + 0x180, POOL_BITS, words(pool))
        self.seed_register_set(REGION, spill_excluded, 2)
        self.seed_register_set(REGION + 0x18, pool, 16)
        self.seed_register_set(EXCLUSIONS, excluded, 2)
        previous_allocations = self.allocations.copy()
        result = self.request(label, ordinal)
        assert self.allocations == previous_allocations
        return result

    def request(self, label, ordinal):
        self.put(RSP + 0x28, "Q", EXCLUSIONS)
        self.put(RESULT, "HB", 0xFFFF, 0)
        self.checks, self.return_sites = [], []
        first, = self.get(block(label), "Q")
        pc = first + ordinal * 32 if ordinal >= 0 else 0
        result = self.call(SCRATCH, ((UC_X86_REG_RCX, REGION), (UC_X86_REG_RDX, RESULT),
                                     (UC_X86_REG_R8, node(label)), (UC_X86_REG_R9, pc)), count=120_000)
        assert result == RESULT
        register, found = self.get(RESULT, "HB")
        assert len(self.return_sites) == found
        used_spill = found == 1 and self.return_sites[0] != 0x8594D7
        return (register if found else None, used_spill), tuple(self.checks)


def compare(image):
    probe = ScratchProbe(image)
    digest = hashlib.sha256()
    totals = dict(choices=0, liveness_choices=0, cached_spill_choices=0, unavailable=0, liveness_lookups=0,
                  block_positions=0, region_boundaries=0, caller_exclusions=0, second_word_choices=0)
    graph = {0: (1, 2), 1: (3,), 2: (3,), 3: ()}
    masks = (frozenset(), frozenset((51, 53, 119)), frozenset((54, 56, 60, 120)),
             frozenset(i for i in TEMPORARY_GPR_CANDIDATES if i < 64), TEMPORARY_GPR_CANDIDATES)
    pools = (frozenset(), frozenset((51, 53, 54, 119, 120)), TEMPORARY_GPR_CANDIDATES - {FRAME_REGISTER})
    excluded_cases = (frozenset(), frozenset((53, 55)), frozenset((51, 54, 56, 120)))
    for temp_options, pool, excluded, left, right, ordinal, reverse in product(
        ((True, True), (False, True), (True, False)), pools, excluded_cases, range(len(masks)), (0, 2, 4),
        (-1, 0, 1), (False, True),
    ):
        rotated = {label: successors[::-1] if reverse else successors for label, successors in graph.items()}
        probe.prepare_nested(rotated, {0: 3}, {0: 2}, frozenset())
        region = probe.nested()
        assert region.admitted
        probe.prepare_ordering(0, 3, (0, *dict(region.members)[0], 3), False)
        accepted, order, _, _ = probe.synthesize()
        assert accepted and order == rotated[0]
        live = {(label, index): masks[(seed + 1 + index) % len(masks)]
                for label, seed in enumerate((4, left, right, 3)) for index in (-1, 0, 1)}
        empty = {2} if ordinal == -1 else set()
        state = probe.seed_liveness(tuple(graph), live, empty)
        requested = (1, ordinal)
        region_positions = tuple(position for label in order for position in (
            (label, -1 if label in empty else 0), (label, -1),
        ))
        spanning = frozenset().union(*(live[position] for position in region_positions))
        spill_excluded = frozenset((FRAME_REGISTER, 53) if left % 2 else (FRAME_REGISTER, 51, 119))
        expected = select_region_scratch_register(live[requested], spanning, pool, excluded, spill_excluded,
                                                  probe.frame_aliases, use_liveness=all(temp_options))
        actual, reads = probe.select(*requested, *temp_options, excluded, spill_excluded, pool)
        assert actual == expected, (temp_options, pool, excluded, left, right, ordinal, actual, expected)
        expected_reads = (*region_positions, requested, requested) if all(temp_options) else ()
        assert reads == expected_reads, (reads, expected_reads)
        assert all(probe.get(buffer, f"{WORD_COUNT}Q") == mask for buffer, mask in state)
        result, spilled = actual
        digest.update(json.dumps((actual, reads)).encode())
        totals["choices"] += 1
        totals["caller_exclusions"] += bool(excluded)
        totals["liveness_lookups"] += len(reads)
        totals["block_positions"] += ordinal == -1
        totals["region_boundaries"] += len(reads) - 2 if reads else 0
        totals["second_word_choices"] += result is not None and result >= 64
        totals["unavailable" if result is None else "cached_spill_choices" if spilled else "liveness_choices"] += 1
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
