"""Replay Intel's slot numbering, linear emission, and unconditional spill lowering."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.mispredict import DEFAULT_OPTIONS, MASK32, lower_unconditional_spill, number_conversion_slots, stack_fits
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_mispredict_admission import OPTIONS, STACK_GATE
from .audit_intel_mispredict_flags_preserve import StagedOperation
from .audit_intel_mispredict_legality import REGION
from .audit_intel_mispredict_linear_order import EPILOGUE, PROLOGUE
from .audit_intel_mispredict_memory_gep import COPIED_VTABLE, REMAP
from .audit_intel_mispredict_scratch import FRAME_REGISTER
from .audit_intel_mispredict_spills import SPILL_RECORD
from .audit_intel_mispredict_stack_frame import STACK_REG, StackFrameProbe
from .audit_intel_mispredict_stages import RECORD_VTABLE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import VTABLE, map_ranges


LOWER, NUMBER, COPY_ORIGINAL, COPY_OWNED, LOWER_SPILL = 0x859C20, 0x85DB60, 0x1160500, 0x1160570, 0x1161150
STORE, LOAD, LOAD_INDEXED = 0x3AA070, 0x3AA260, 0x3AA2D0
THRESHOLD = OPTIONS["max_stack_instructions"]
OUTPUT = 0x5480000
METHODS = ((RECORD_VTABLE, 0x18, COPY_ORIGINAL), (COPIED_VTABLE, 0x18, COPY_OWNED),
           (SPILL_RECORD, 0x18, LOWER_SPILL), (VTABLE, 0x840, STORE), (VTABLE, 0x860, LOAD),
           (VTABLE, 0x848, LOAD_INDEXED))
RANGES = {
    "verify_stack_instruction_count": (STACK_GATE, 0x859C12),
    "number_stack_slot_indices_and_flag_offsets": (NUMBER, 0x85DBD2),
    "lower_linearized_region": (LOWER, 0x859CB5),
    "lower_borrowed_instruction": (COPY_ORIGINAL, 0x1160564),
    "lower_owned_instruction": (COPY_OWNED, 0x11605D4),
    "lower_register_spill_record": (LOWER_SPILL, 0x116138C),
    "get_lowering_owner_context": (0x8577C0, 0x8577D4),
    "reserve_output_instruction_vector": (0x3B3260, 0x3B33DD),
    "construct_x86_store": (STORE, 0x3AA25D),
    "construct_x86_load": (LOAD, 0x3AA2C4),
    "construct_x86_indexed_load": (LOAD_INDEXED, 0x3AA4F2),
    "initialize_stack_instruction_threshold": (THRESHOLD.store, THRESHOLD.store + 10),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, target in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (base + target,)
    default = instructions[THRESHOLD.store]
    assert rip_target(default, 0) == THRESHOLD.storage
    assert default.operands[1].imm == DEFAULT_OPTIONS.max_stack_instructions
    for site, mnemonic, operands in (
        (0x859BBF, "cmp", "dword ptr [rdx + 0x20], 5"), (0x859C00, "call", "0x85db60"),
        (0x85DB9D, "mov", "dword ptr [rax + 0x20], ecx"), (0x85DBC7, "mov", "dword ptr [rcx + 0x24], edx"),
        (0x859C42, "mov", "rdi, qword ptr [rax + 0x80]"), (0x859C76, "call", "qword ptr [rax + 0x18]"),
        (0x859C7B, "je", "0x859cb1"), (0x1160516, "call", "0x3b3260"), (0x1160586, "call", "0x3b3260"),
        (0x1161195, "cmp", "byte ptr [rbp + 0x40], r15b"), (0x11611C2, "shl", "ebx, 3"),
        (0x11612BF, "shl", "ebx, 3"), (0x11612D7, "mov", "dword ptr [rsp + 0x28], 8"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, stack_instruction_limit=DEFAULT_OPTIONS.max_stack_instructions,
                synthetic_inputs=["decoded and staged program, stack slot types and order, and runtime allocation"])


class LowerListProbe(StackFrameProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        page = THRESHOLD.storage & -0x1000
        if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(OUTPUT, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for table, slot, target in METHODS:
            if table != VTABLE:
                map_ranges(self.machine, image, ((table, table + 0x20),), UC_PROT_READ, reuse_pages=True)
            self.put(table + slot, "Q", target)
        for target in (COPY_ORIGINAL, COPY_OWNED, LOWER_SPILL):
            self.machine.hook_add(UC_HOOK_CODE, self.note_lowering, begin=target, end=target)
        self.machine.emu_start(THRESHOLD.store, THRESHOLD.store + 10, count=2)
        assert self.get(THRESHOLD.storage, "I") == (DEFAULT_OPTIONS.max_stack_instructions,)

    def note_lowering(self, uc, address, size, data):
        record, output, region, _ = self.arguments()
        assert output == OUTPUT and region == REGION
        self.lowered.append((self.input_addresses[record], address))

    def init_slots(self, top_slot, spills, flags):
        slots = tuple(self.reserve(0x28) for _ in range(int(top_slot) + spills + flags))
        spill_slots, flag_slots = slots[:int(top_slot) + spills], slots[int(top_slot) + spills:]
        for slot in slots:
            self.put(slot + 0x20, "2I", MASK32, MASK32)
        self.put(REMAP, "Q", spill_slots[0] if top_slot else 0)
        for header, group in ((REMAP + 8, spill_slots[int(top_slot):]), (REMAP + 0x28, flag_slots)):
            base = self.reserve(8 * len(group)) if group else 0
            self.put(header, "QII", base, len(group), len(group))
            if group:
                self.put(base, f"{len(group)}Q", *group)
        return spill_slots, flag_slots

    def emit(self, blocks, spilled, flagged, prefix):
        original = self.read_blocks(blocks)
        self.input_addresses = {address: (label, index) for label, rows in original.items()
                                for index, (address, _) in enumerate(rows)}
        for owner in (PROLOGUE, EPILOGUE):
            first, = self.get(owner + 0x58, "Q")
            self.input_addresses[first - 8] = self.node_ids[owner], 0
        self.put(OUTPUT, "QII", OUTPUT + 0x10, int(prefix), 2)
        if prefix:
            self.put_instruction(OUTPUT + 0x10, self.reserve(32), self.opcodes["MOV64ri"], 0, 0x155,
                                 ((REGISTER, 51), (IMMEDIATE, 7)))
        self.lowered = []
        fitted = self.call(STACK_GATE, ((UC_X86_REG_RCX, REGION),), count=120_000) & 255
        assert fitted in (0, 1)
        numbering = tuple(self.get(address + 0x20, "2I") for address in (*spilled, *flagged))
        accepted = bool(fitted and (self.call(LOWER, ((UC_X86_REG_RCX, REGION), (UC_X86_REG_RDX, OUTPUT)),
                                             count=325_000) & 255))
        vector, count, cap = self.get(OUTPUT, "QII")
        assert count <= cap
        native_rows = tuple(Instruction(*self.instruction(vector + 32 * index)) for index in range(count))
        output_operands = {self.get(vector + i * 32 + 0x10, "Q")[0] for i, row in enumerate(native_rows) if row.operands}
        source_operands = set()
        for rows in original.values():
            for address, row in rows:
                if isinstance(row, Instruction) and row.operands:
                    kind, = self.get(address + 0x20, "I")
                    source = self.get(address + 0x30, "Q")[0] if kind == 0 else address + 0x30
                    source_operands.add(self.get(source + 0x10, "Q")[0])
        assert output_operands.isdisjoint(source_operands)
        assert self.read_blocks(blocks) == original
        return bool(fitted), numbering, accepted, native_rows, vector != OUTPUT + 0x10


def compare(image):
    probe = LowerListProbe(image)
    digest = hashlib.sha256()
    totals = dict(regions=0, stack_check_rejections=0, record_rejections=0, lowered_regions=0, assigned_slots=0,
                  emitted_instructions=0, raw_copies=0, owned_copies=0, spill_saves=0, spill_restores=0,
                  output_growth=0, prefilled_outputs=0)
    rax, r8 = ((REGISTER, i) for i in (51, 119))
    nop = Instruction("NOOP", 0, 1, ())
    literal = Instruction("MOV64ri", 0x41, 0x401, (rax, (IMMEDIATE, -512)))
    second_literal = Instruction("MOV64ri", 0x11, 0x402, (r8, (IMMEDIATE, 0x1050)))
    for spills, flags, top, reversed_arms, variant, prefix in product((0, 1, 4), (0, 2, 9), (False, True), (False, True),
                                                                     range(5), (False, True)):
        graph = {0: (2, 1) if reversed_arms else (1, 2), 1: (3,), 2: (3,), 3: ()}
        blocks = {0: (literal, nop), 1: (literal, nop, second_literal, nop),
                  2: (nop, literal, nop, second_literal), 3: (second_literal, nop)}
        live = {(label, ordinal): frozenset() for label, rows in blocks.items() for ordinal in range(-1, len(rows))}
        _, order = probe.prepare_flag_region(graph, {0: 3}, blocks, live, frozenset(), frozenset((FRAME_REGISTER,)), True)
        spill_slots, flag_slots = probe.init_slots(top, spills, flags)
        has_slots = bool(spill_slots)
        spill_rows = {}
        if has_slots and variant >= 1:
            spill_rows.update({(1, 1): (False, 51, 0, 0), (1, 3): (True, 51, 0, 0),
                               (2, 0): (False, 119, len(spill_slots) - 1, int(variant == 3)),
                               (2, 2): (True, 119, len(spill_slots) - 1, 0)})
        if has_slots and variant >= 2:
            spill_rows.update({(0, 0): (False, 119, 0, 0), (3, 1): (True, 119, 0, 0)})
        modes = {label: tuple(StagedOperation(5, spill_rows[label, i][-1]) if (label, i) in spill_rows
                              else StagedOperation((label + i + variant) % 2, 0) for i in range(len(rows)))
                 for label, rows in blocks.items()}
        probe.stage_variants(blocks, modes)
        before = probe.read_blocks(blocks)
        for (label, index), (restore, reg, slot, _) in spill_rows.items():
            address = before[label][index][0]
            probe.put(address + 0x30, "BxH4xQ", restore, reg, spill_slots[slot])
        probe.seed_boundary(PROLOGUE, 0x511)
        probe.seed_boundary(EPILOGUE, 0x512)
        threshold = DEFAULT_OPTIONS.max_stack_instructions if variant != 3 else 6
        probe.put(THRESHOLD.storage, "I", threshold)
        fitted, numbers, accepted, rows, grown = probe.emit(blocks, spill_slots, flag_slots, prefix)
        predicted_fit = stack_fits(len(spill_rows)) if variant != 3 else len(spill_rows) <= threshold
        assert fitted == predicted_fit
        reg_numbers, flag_numbers = number_conversion_slots(spills, flags, top)
        expected_numbers = (*((number, MASK32) for number in reg_numbers), *((MASK32, number) for number in flag_numbers))
        assert numbers == (expected_numbers if fitted else ((MASK32, MASK32),) * (len(spill_slots) + len(flag_slots)))
        expected = [Instruction("MOV64ri", 0, 0x155, (rax, (IMMEDIATE, 7)))] if prefix else []
        visits = []
        lowered = fitted
        if fitted:
            visits.append(((-1, 0), COPY_OWNED))
            expected.extend(probe.boundary(PROLOGUE))
            for label in order:
                for index, (_, row) in enumerate(before[label]):
                    kind = modes[label][index].kind
                    if kind == 5:
                        visits.append(((label, index), LOWER_SPILL))
                        restore, register, slot, mode = spill_rows[label, index]
                        if mode and not restore:
                            lowered = False
                            break
                        expected.append(lower_unconditional_spill(register, restore, slot, STACK_REG))
                        totals["spill_restores" if restore else "spill_saves"] += 1
                    else:
                        visits.append(((label, index), COPY_OWNED if kind else COPY_ORIGINAL))
                        expected.append(row)
                        totals["owned_copies" if kind else "raw_copies"] += 1
                if not lowered:
                    break
            if lowered:
                visits.append(((-2, 0), COPY_OWNED))
                expected.extend(probe.boundary(EPILOGUE))
        assert (accepted, rows, probe.lowered) == (lowered, tuple(expected), visits), (
            graph, spills, flags, top, variant, prefix, accepted, rows, lowered, expected, probe.lowered, visits,
        )
        digest.update(json.dumps((fitted, numbers, accepted, rows, probe.lowered, grown)).encode())
        totals["regions"] += 1
        totals["stack_check_rejections"] += not fitted
        totals["record_rejections"] += fitted and not accepted
        totals["lowered_regions"] += accepted
        totals["assigned_slots"] += len(numbers) if fitted else 0
        totals["emitted_instructions"] += len(rows) - int(prefix)
        totals["output_growth"] += grown
        totals["prefilled_outputs"] += prefix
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
