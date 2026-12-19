"""Replay the native stack operand rebasing and flag-preserving stack movement."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.mispredict import conversion_frame_size, conversion_stack_moves, offset_stack_reference, walk_region
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_mispredict_flags_preserve import FlagsPreservationProbe, StagedOperation
from .audit_intel_mispredict_legality import REGION
from .audit_intel_mispredict_linear_order import EPILOGUE, PROLOGUE
from .audit_intel_mispredict_memory_gep import COPIED_VTABLE, REMAP, TOP
from .audit_intel_mispredict_scratch import FRAME_REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


OFFSET, WALK, WORKER, MOVE = 0x860690, 0x861910, 0x860850, 0x860BD0
SUBTRACT, RESTORE, CEIL, SSE_CEIL = 0x3A9BC0, 0x3A9E20, 0x1706DD0, 0x171E440
CONSTANT, CPU_LEVEL, STACK_REG = 0x1D9F108, 0x215BE80, 0x3D
RANGES = {
    "offset_stack_ref_stage": (OFFSET, 0x860843),
    "walk_region_for_stack_rebasing": (WALK, 0x861E68),
    "rebase_native_stack_memory_operands": (WORKER, 0x860BAF),
    "move_stack_pointer_stage": (MOVE, 0x860E4E),
    "build_x86_stack_decrement": (SUBTRACT, 0x3A9E14),
    "build_x86_stack_increment": (RESTORE, 0x3AA06E),
    "round_up_flag_bytes": (CEIL, 0x1706E9A),
    "round_up_flag_bytes_sse41": (SSE_CEIL, 0x171E447),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, target in ((0x1D9F0D8, 16, OFFSET), (0x1D9F0F0, 16, MOVE),
                                (VTABLE, 0x830, SUBTRACT), (VTABLE, 0x838, RESTORE)):
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (base + target,)
    assert struct.unpack("<d", read_rva(image, CONSTANT, 8)) == (0.125,)
    assert rip_target(instructions[0x86089D], 1) == rip_target(instructions[0x860BEA], 1) == CONSTANT
    assert rip_target(instructions[0x8609E1], 1) == rip_target(instructions[0x860CBF], 1) == COPIED_VTABLE
    for site, mnemonic, operands in (
        (0x86074C, "call", "0x861910"), (0x861BE7, "call", "0x860850"),
        (0x860916, "cmp", "eax, ecx"), (0x860AF9, "cmp", "eax, ecx"),
        (0x8609AE, "call", "qword ptr [rax + 0x4f8]"), (0x860B50, "call", "qword ptr [rax + 0x4f8]"),
        (0x860C85, "mov", "r9b, 1"), (0x860CAB, "call", "qword ptr [rax + 0x830]"),
        (0x860D6A, "mov", "r9b, 1"), (0x860D90, "call", "qword ptr [rax + 0x838]"),
        (0x3A9C04, "mov", "dword ptr [rdx], 0x82f"), (0x3A9E64, "mov", "dword ptr [rdx], 0x82f"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, flag_bytes_per_slot=1, stack_slot_bytes=8, synthetic_inputs=[
        "decoded region, inputs with original and copied instructions, and remap slot counts",
        "boundary records and runtime allocation",
    ])


class StackFrameProbe(FlagsPreservationProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((CONSTANT, CONSTANT + 8), (0x1754140, 0x1754148),
                                         (CPU_LEVEL, CPU_LEVEL + 4)), UC_PROT_READ, reuse_pages=True)
        self.put(VTABLE + 0x830, "Q", SUBTRACT)
        self.put(VTABLE + 0x838, "Q", RESTORE)
        self.machine.hook_add(UC_HOOK_CODE, self.note_rebase, begin=WORKER, end=WORKER)

    def note_rebase(self, uc, address, size, data):
        state, target, _, _ = self.arguments()
        assert self.get(state, "2QH") == (REGION, BUILDER, STACK_REG)
        self.rebases.append(self.node_ids[target])

    def boundary(self, owner):
        sentinel = owner + 0x50
        current, = self.get(sentinel + 8, "Q")
        previous, records = sentinel, []
        while current != sentinel:
            record = current - 8
            assert self.get(current, "Q") == (previous,)
            table, kind, target = self.get(record, "Q24xI4xQ")
            assert target == owner
            records.append(self.read_record(record, kind, table, self.node_ids[owner]))
            previous, current = current, self.get(current + 8, "Q")[0]
        assert self.get(sentinel, "Q") == (previous,)
        return tuple(records)

    def seed_boundary(self, owner, location):
        record = self.reserve(0x50)
        sentinel = owner + 0x50
        self.put(record, "3Q", COPIED_VTABLE, sentinel, sentinel)
        self.put(record + 0x20, "I4xQ", 1, owner)
        self.put_instruction(record + 0x30, record + 0x50, self.opcodes["NOOP"], 0, location, ())
        self.put(sentinel, "2Q", record + 8, record + 8)

    def transform(self, blocks, spill_slots, flags, top_slot, sse41):
        self.put(CPU_LEVEL, "I", 2 if sse41 else 0)
        self.put(REMAP, "Q", TOP if top_slot else 0)
        self.put(REMAP + 0x10, "I", spill_slots)
        self.put(REMAP + 0x30, "I", flags)
        self.rebases = []
        registers = ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, REGION))
        assert self.call(OFFSET, registers, count=300_000) & 255 == 1
        rebased = self.read_blocks(blocks)
        assert self.call(MOVE, registers, count=120_000) & 255 == 1
        assert self.read_blocks(blocks) == rebased
        return rebased, self.boundary(PROLOGUE), self.boundary(EPILOGUE)


def compare(image):
    probe = StackFrameProbe(image)
    digest = hashlib.sha256()
    totals = dict(regions=0, checked_blocks=0, moved_frames=0, no_frame=0, copied_original_memory_records=0,
                  updated_copied_memory_records=0, symbol_based_memory=0, unrelated_records_unchanged=0,
                  zero_frame_copies=0, sse41_regions=0)
    rsp, rbp, esp, rax, rcx = ((REGISTER, probe.names.index(name)) for name in ("RSP", "RBP", "ESP", "RAX", "RCX"))
    assert rsp[1] == STACK_REG
    nop = Instruction("NOOP", 0, 1, ())
    move = Instruction("MOV64rr", 0, 2, (rcx, rax))
    addresses = ((rsp, (IMMEDIATE, -128)), (rsp, (IMMEDIATE, 32)), (rsp, (SYMBOL, 0x53AC000)),
                 (rbp, (IMMEDIATE, -48)), (esp, (IMMEDIATE, 16)))
    loads = tuple(Instruction("MOV64rm", 0x40, 0x100 + idx,
                              (rax, base, (IMMEDIATE, 1), (REGISTER, 0), value, (REGISTER, 0)))
                  for idx, (base, value) in enumerate(addresses))
    store = Instruction("MOV64mr", 8, 0x200, (rsp, (IMMEDIATE, 4), rcx, (IMMEDIATE, -8), (REGISTER, 0), rax))
    store_alt = store._replace(operands=(rbp, *store.operands[1:]))
    entries = (*((row, 1) for row in loads), (store, 0), (store_alt, 0), (nop, None), (move, None))
    graph = {0: (1, 2), 1: (3,), 2: (3,), 3: ()}
    for spills, flags, top, variant, reverse in product((0, 1, 3), (0, 1, 7, 8, 9, 16, 17), (False, True),
                                                         (0, 1, 2), (False, True)):
        ready_graph = {label: slots[::-1] if reverse else slots for label, slots in graph.items()}
        rows = {0: entries[:2], 1: entries, 2: entries[::-1], 3: entries[5:7]}
        blocks = {label: tuple(row for row, _ in items) for label, items in rows.items()}
        live = {(label, index): frozenset() for label, items in rows.items() for index in range(-1, len(items))}
        links, _ = probe.prepare_flag_region(ready_graph, {0: 3}, blocks, live, frozenset(),
                                             frozenset((FRAME_REGISTER,)), True)
        inputs = {label: tuple(StagedOperation(2 if row == move else int((index + variant) % 3 == 1), 0)
                               for index, row in enumerate(items)) for label, items in blocks.items()}
        probe.stage_variants(blocks, inputs)
        probe.seed_boundary(PROLOGUE, 0x541)
        probe.seed_boundary(EPILOGUE, 0x542)
        prologue, epilogue = probe.boundary(PROLOGUE), probe.boundary(EPILOGUE)
        original = probe.read_blocks(blocks)
        sse41 = (spills + flags + variant) % 2 == 1
        rebased, start, end = probe.transform(blocks, spills, flags, top, sse41)
        frame = conversion_frame_size(spills, flags, top)
        moves = conversion_stack_moves(frame, STACK_REG)
        assert start == (*moves[:1], *prologue) and end == (*epilogue, *moves[1:])
        visits = tuple(label for label in walk_region(0, 3, links) if label not in (0, 3))
        assert tuple(probe.rebases) == visits
        for label, records in original.items():
            assert len(rebased[label]) == len(records)
            for index, ((previous, row), (current, adjusted)) in enumerate(zip(records, rebased[label], strict=True)):
                kind = inputs[label][index].kind
                memory_index = rows[label][index][1]
                expected = offset_stack_reference(row, memory_index, STACK_REG, frame) if label in visits and kind < 2 else None
                assert adjusted == (row if expected is None else expected), (label, row, adjusted, expected, frame)
                assert (current != previous) == (kind == 0 and expected is not None)
                assert probe.get(current + 0x20, "I") == (1 if expected is not None else kind,)
                if expected is None:
                    totals["unrelated_records_unchanged"] += 1
                else:
                    totals["copied_original_memory_records" if kind == 0 else "updated_copied_memory_records"] += 1
                    totals["symbol_based_memory"] += row.operands[memory_index + 3][0] == SYMBOL
                    totals["zero_frame_copies"] += not frame and kind == 0
        digest.update(json.dumps((frame, sse41, visits, {label: tuple(row for _, row in records)
                                                       for label, records in rebased.items()}, start, end),
                                 sort_keys=True).encode())
        totals["regions"] += 1
        totals["checked_blocks"] += len(visits)
        totals["moved_frames" if frame else "no_frame"] += 1
        totals["sse41_regions"] += sse41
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
