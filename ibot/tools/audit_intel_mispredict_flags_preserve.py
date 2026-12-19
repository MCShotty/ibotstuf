"""Replay Intel's native condition capture and EFLAGS reload placement."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.mispredict import (
    FlagCapture, FlagReload, TEMPORARY_GPR_CANDIDATES, flag_record_placement, select_region_scratch_register,
    simple_register_move, walk_region,
)
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_jump_registers import EFLAGS
from .audit_intel_mispredict_flags_compute import FLAGS_VTABLE, FlagsComputationProbe
from .audit_intel_mispredict_legality import REGION
from .audit_intel_mispredict_linear_order import PROLOGUE
from .audit_intel_mispredict_memory_gep import COPIED_VTABLE, GEP_VTABLE
from .audit_intel_mispredict_region_entry import node
from .audit_intel_mispredict_rewrite import CONTEXT
from .audit_intel_mispredict_scratch import FRAME_REGISTER
from .audit_intel_mispredict_simple_moves import MOVE_VTABLE
from .audit_intel_mispredict_spill_exclusions import descriptor_registers
from .audit_intel_mispredict_spills import SPILL_RECORD
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import DESCRIPTORS, map_ranges


STAGE, WALK, BLOCK, DEFINES_FLAGS, RELOAD = 0x856430, 0x857260, 0x856710, 0x856670, 0x856BB0
MODE_FIELDS = {3: (0x70, 0x6A, 0), 4: (0x70, 0x68, GEP_VTABLE), 5: (0x48, 0x40, SPILL_RECORD)}
RANGES = {
    "spill_and_restore_eflags_stage": (STAGE, 0x85666B),
    "walk_region_for_flag_preservation": (WALK, 0x8577B8),
    "place_block_flag_captures_and_reloads": (BLOCK, RELOAD),
    "has_implicit_x86_flags_definition": (DEFINES_FLAGS, BLOCK),
    "insert_flag_reload_before_staged_operation": (RELOAD, 0x856CD2),
}


class StagedOperation(NamedTuple):
    kind: int
    mode: int


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    assert struct.unpack("<Q", read_rva(image, 0x1D9EFC0 + 16, 8)) == (base + STAGE,)
    assert all(rip_target(instructions[site], 1) == FLAGS_VTABLE for site in (0x856499, 0x8567E0, 0x856BF2))
    assert all(image.get_string_at_rva(rip_target(instructions[site], 1)) == b".jcc" for site in (0x8564CF, 0x856818))
    for site, mnemonic, operands in (
        (0x856629, "call", "0x857260"), (0x857537, "call", "0x856710"), (0x85674F, "call", "0x1161df0"),
        (0x8567A0, "call", "0x856670"), (0x8567A9, "mov", "rdi, qword ptr [rdi]"),
        (0x85692B, "mov", "rdx, qword ptr [rdi + 8]"), (0x8569ED, "call", "0x856bb0"),
        (0x8569D5, "cmp", "byte ptr [rcx + 0x68], 0"), (0x856B79, "cmp", "byte ptr [rcx + 0x40], 0"),
        (0x856B8B, "cmp", "byte ptr [rcx + 0x6a], 0"), (0x856C3F, "call", "0x8591a0"),
        (0x856C90, "mov", "rcx, qword ptr [rax + 0xb8]"), (0x856CB8, "mov", "byte ptr [rax], 0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, record_vtable=FLAGS_VTABLE, capture_suffix=".jcc",
                synthetic_inputs=["decoded instructions and staged record variants", "cached liveness and runtime allocation"])


class FlagsPreservationProbe(FlagsComputationProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1EE17A4, 0x1EE17A9),), UC_PROT_READ, reuse_pages=True)
        for site, hook in ((BLOCK, self.note_preservation), (0x856C3F, self.note_request), (0x856C44, self.note_result)):
            self.machine.hook_add(UC_HOOK_CODE, hook, begin=site, end=site)

    def note_preservation(self, uc, address, size, data):
        context, target, _, _ = self.arguments()
        region, context_pointer = self.get(context, "2Q")
        assert region == REGION and self.get(context_pointer, "Q") == (CONTEXT,)
        self.preservation.append(self.node_ids[target])

    def read_record(self, address, kind, table, label):
        if kind in MODE_FIELDS:
            size, offset, vtable = MODE_FIELDS[kind]
            assert self.allocations[address] == size and table == vtable
            return StagedOperation(kind, self.get(address + offset, "H")[0])
        if kind == 6:
            assert table == FLAGS_VTABLE and self.allocations[address] == 0x48
            mode, first, second, slot, source = self.get(address + 0x30, "BxHH2xQQ")
            if mode == 0:
                assert first == second == 0 and label in (self.node_ids[source], -1)
                assert self.get(source + 0xB0, "Q") == (slot,)
                return FlagCapture(self.slot_name(slot), self.node_ids[source])
            if mode == 2:
                assert second == source == 0 and self.get(node(label) + 0xB8, "Q") == (slot,)
                return FlagReload(first, self.slot_name(slot))
        return super().read_record(address, kind, table, label)

    def stage_variants(self, blocks, variants):
        for label, records in self.read_blocks(blocks).items():
            assert len(records) == len(variants[label])
            for (address, row), (kind, mode) in zip(records, variants[label], strict=True):
                if kind == 0:
                    continue
                if kind == 1:
                    size, table = 0x50, COPIED_VTABLE
                elif kind == 2:
                    size, table = 0x38, MOVE_VTABLE
                else:
                    size, offset, table = MODE_FIELDS[kind]
                previous, following = self.get(address + 8, "2Q")
                staged = self.reserve(size)
                self.put(staged, "3Q", table, previous, following)
                self.put(staged + 0x20, "I4xQ", kind, node(label))
                if kind == 1:
                    source, = self.get(address + 0x30, "Q")
                    self.machine.mem_write(staged + 0x30, bytes(self.machine.mem_read(source, 0x20)))
                elif kind == 2:
                    self.put(staged + 0x30, "2H", *simple_register_move(row))
                else:
                    self.put(staged + offset, "H", mode)
                self.put(previous + 8, "Q", staged + 8)
                self.put(following, "Q", staged + 8)
                del self.allocations[address]

    def preserve(self, blocks):
        self.preservation, self.requests, self.choices = [], [], []
        result = self.call(STAGE, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, REGION)), count=300_000) & 255
        assert result in (0, 1)
        sentinel = PROLOGUE + 0x50
        link, = self.get(sentinel + 8, "Q")
        captures = []
        while link != sentinel:
            table, kind, owner = self.get(link - 8, "Q24xI4xQ")
            assert owner == PROLOGUE and kind in (5, 6)
            if kind == 6:
                captures.append(self.read_record(link - 8, kind, table, -1))
            link, = self.get(link + 8, "Q")
        assert len(captures) == 1
        return bool(result), self.read_blocks(blocks), captures[0], self.flag_slots()


def flag_effect(probe, row, variant):
    kind, mode = variant
    if kind < 2:
        opcode = probe.opcodes[row.opcode]
        descriptor = read_rva(probe.image, DESCRIPTORS - opcode * 32, 32)
        implicit = descriptor_registers(probe.image, opcode)
        if implicit is not None and EFLAGS in implicit[descriptor[8]:]:
            return "define"
    elif kind == 2 or mode & 0xFF:
        return "predicate"
    return "none"


def expected_preservation(probe, links, exit_block, conditional, order, blocks, variants, live, pool,
                          exclusions, use_live, before, names):
    spanning = frozenset().union(*(live[label, ordinal] for label in order for ordinal in (-1, 0)))
    visits, requests, choices, capture_names = [], [], [], ["b0.jcc"]
    after = before.copy()
    accepted = True
    for label in walk_region(0, exit_block, links):
        if label in (0, exit_block):
            continue
        visits.append(label)
        effects = ("none", *(flag_effect(probe, row, variant)
                   for row, variant in zip(blocks[label], variants[label])))
        placement = flag_record_placement(effects, label in conditional)
        if placement is None:
            accepted = False
            break
        capture_index, reload_indices = placement
        capture = None
        if capture_index is not None:
            capture = FlagCapture(f"b{label}.jcc", label)
            capture_names.append(capture.slot)
        rows = []
        prior_raw = 0
        for index, row in enumerate(before[label]):
            if index and variants[label][index - 1].kind == 0:
                prior_raw = index - 1
            if accepted and index in reload_indices:
                requests.append((label, prior_raw, ()))
                choice = select_region_scratch_register(live[label, prior_raw], spanning, pool, frozenset(),
                                                        exclusions, probe.frame_aliases, use_liveness=use_live)
                choices.append(choice)
                if choice[0] is None:
                    accepted = False
                else:
                    rows.append(FlagReload(choice[0], f"b{label}.eflags"))
            rows.append(row)
            if index == capture_index:
                rows.append(capture)
        after[label] = tuple(rows)
        if not accepted:
            break
    return accepted, after, FlagCapture("b0.jcc", 0), (*names, *capture_names), visits, requests, choices


def compare(image):
    probe = FlagsPreservationProbe(image)
    digest = hashlib.sha256()
    totals = dict(regions=0, accepted=0, missing_flag_definitions=0, failed_reloads=0, captured_conditions=0,
                  reloads=0, spilled_reloads=0, raw_writers=0, copied_writers=0, ignored_memory_or_spill_modes=0)
    rax, rcx, r8 = ((REGISTER, reg) for reg in (51, 54, 119))
    nop = Instruction("NOOP", 0, 1, ())
    add = Instruction("ADD64rr", 0, 2, (rax, rax, rcx))
    multiply = Instruction("MUL64r", 0, 3, (r8,))
    move = Instruction("MOV64rr", 0, 4, (rcx, r8))
    jcc = Instruction("JCC_1", 0, 5, ((SYMBOL, 0), (IMMEDIATE, 7)))
    plain, copied, pred_move = StagedOperation(0, 0), StagedOperation(1, 0), StagedOperation(2, 0)
    boring, dirty, copy_dirty, shift = (nop, plain), (add, plain), (multiply, copied), (move, pred_move)
    memory_and_spills = tuple((nop, StagedOperation(kind, mode))
                              for kind, mode in ((3, 0), (3, 1), (4, 0), (4, 1), (5, 0), (5, 0x100), (5, 0x101)))
    patterns = (
        (boring, shift), (dirty, shift, shift, boring, dirty, shift), (copy_dirty, shift, copy_dirty, shift),
        (dirty, *memory_and_spills), (boring, dirty, boring, memory_and_spills[3], copy_dirty, shift),
        (copy_dirty, memory_and_spills[4], memory_and_spills[5], shift),
        (dirty, shift, dirty, memory_and_spills[6], dirty, memory_and_spills[1]),
    )
    shapes = (
        (((1, 2), (3,), (3,), ()), {0: 3}),
        (((1, 2), (6,), (3, 4), (6,), (6,), (), ()), {0: 6, 2: 6}),
    )
    modes = ((True, frozenset(), False), (True, frozenset(), True), (True, frozenset((54, 119)), True),
             (False, frozenset((51, 54)), True))
    for (adjacency, postdom), reverse, pattern, tested, (use_live, pool, mask_later) in product(
        shapes, (False, True), patterns, (1, 2), modes,
    ):
        graph = {label: targets[::-1] if reverse else targets for label, targets in enumerate(adjacency)}
        rows = {label: (pattern if label == tested else (dirty, boring, shift)) for label in graph}
        blocks = {label: (*tuple(row for row, _ in inputs), *((jcc,) if label in postdom else ()))
                  for label, inputs in rows.items()}
        variants = {label: tuple(variant for _, variant in inputs) for label, inputs in rows.items()}
        live = {(label, ordinal): TEMPORARY_GPR_CANDIDATES if mask_later and ordinal > 0 else frozenset()
                for label, block_rows in blocks.items() for ordinal in range(-1, len(block_rows))}
        exclusions = frozenset((FRAME_REGISTER,))
        links, order = probe.prepare_flag_region(graph, postdom, blocks, live, pool, exclusions, use_live)
        probe.stage_variants(blocks, variants)
        ready, staged, names, _ = probe.compute(blocks)
        assert ready
        before = {label: tuple(row for _, row in items) for label, items in staged.items()}
        result, after, capture, slots = probe.preserve(blocks)
        observed = (result, {label: tuple(row for _, row in items) for label, items in after.items()},
                    capture, slots, probe.preservation, probe.requests, probe.choices)
        expected = expected_preservation(probe, links, postdom[0], postdom, order, blocks, variants, live, pool,
                                         exclusions, use_live, before, names)
        assert observed == expected, (adjacency, reverse, tested, pattern, use_live, pool, observed, expected)
        digest.update(json.dumps(observed, sort_keys=True).encode())
        totals["regions"] += 1
        totals["accepted"] += result
        failed_reload = any(register is None for register, _ in probe.choices)
        totals["missing_flag_definitions"] += not result and not failed_reload
        totals["failed_reloads"] += failed_reload
        totals["captured_conditions"] += len(slots) - len(names)
        totals["reloads"] += sum(register is not None for register, _ in probe.choices)
        totals["spilled_reloads"] += sum(spilled for _, spilled in probe.choices)
        for label in probe.preservation:
            for row, variant in zip(blocks[label], variants[label]):
                if flag_effect(probe, row, variant) == "define":
                    totals["copied_writers" if variant.kind == 1 else "raw_writers"] += 1
                if variant.kind in MODE_FIELDS and not variant.mode & 0xFF:
                    totals["ignored_memory_or_spill_modes"] += 1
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
