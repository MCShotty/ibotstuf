"""Replay Intel's forward scan for the scalar register restore point."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RAX

from ibot.reference.false_dependencies import (
    can_delay_scalar_restore, replace_scalar_merge_source, restore_vector_lanes, scalar_merge_source,
)
from ibot.reference.x86_shortening import Instruction
from .audit_intel_false_dep_recovery import ARENA, RANGES as RECOVERY_RANGES, RecoveryProbe, superregisters
from .audit_intel_false_dep_scalar_merge import XMM15
from .audit_intel_icp_alternate_summary import COLLECT_REGISTERS, COLLECT_SLOT, RANGES as READ_RANGES
from .audit_intel_icp_callee_summary import MODIFIED_REGS, MODIFIED_SLOT, RANGES as WRITE_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_live_transfer import LiveTransferProbe, MEMSET, METHODS, RANGES as MASK_RANGES, WORD_COUNT
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, VTABLE, map_ranges


FUSION_TABLE = (0x309CDC, 0x309D04)
ALIASES, DEFINED_ALIASES, WORDS = 0x5540000, 0x5547000, 0x554E000
RANGES = {
    "scan_and_recover": RECOVERY_RANGES["find_recovery_position_and_rewrite_scalar_conversion"],
    "may_fuse_with_branch": (0x3A3120, 0x3A3127),
    "fusion_opcodes": (0x309CB0, FUSION_TABLE[0]),
    "conditional_branch": (0x39A080, 0x39A08B),
    "descriptor_conditional_branch": (0x2DB630, 0x2DB653),
    "normalize_mask": (0x36C330, 0x36C65C),
    "mask_next_bit": (0x30DFE0, 0x30E0A3),
    "grow_normalized_set": (0x311170, 0x311341),
    "lookup_normalized_register": (0x379AE0, 0x379B96),
    "destroy_lane_definitions": (0x36A810, 0x36A881),
    **{name: MASK_RANGES[name] for name in ("aliases", "is_pseudo", "is_cfi")},
    "read_registers": READ_RANGES["collect_register_operands_and_implicit_reads"],
    "written_registers": WRITE_RANGES["modified_registers_with_overlap"],
}
DISPATCH = (
    (VTABLE, 0x770, 0x3A3120), (VTABLE, 0x20, 0x39A080), (ANALYSIS_VTABLE, 0x20, 0x2DB630),
    (VTABLE, COLLECT_SLOT, COLLECT_REGISTERS), (VTABLE, MODIFIED_SLOT, MODIFIED_REGS),
    *((VTABLE, *METHODS[name]) for name in ("aliases", "is_pseudo", "is_cfi")),
)
ADVANCE, UNKNOWN, SOURCE_OVERLAP, WRITE_OVERLAP = 0x36D7DD, 0x36D973, 0x36D7FA, 0x36D802
CALL_BOUNDARY, FUSED = 0x36D36A, 0x36D3D8


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, target in DISPATCH:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == base + target
    for site, mnemonic, operands in (
        (0x36D392, "call", "qword ptr [rax + 0x770]"), (0x36D3D3, "call", "qword ptr [rax + 0x20]"),
        (0x36D42D, "call", "qword ptr [rax + 0x698]"), (0x36D4CB, "call", "qword ptr [rax + 0x680]"),
        (0x36D5A7, "je", "0x36d603"), (0x36D657, "jne", "0x36d7fa"), (0x36D661, "je", "0x36d7fa"),
        (0x36D671, "jne", "0x36d7fa"), (0x36D681, "jne", "0x36d7fa"), (0x36D71B, "ja", "0x36d802"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    a, b = FUSION_TABLE
    return dict(ranges=ranges, dispatch=DISPATCH, fusion_table_sha256=hashlib.sha256(read_rva(image, a, b - a)).hexdigest(),
                synthetic_inputs=["selected scalar conversion and decoded block", "decoded register alias caches",
                                  "runtime allocation and byte fill"])


class RecoveryScanProbe(RecoveryProbe):
    max_fill = WORD_COUNT * 8
    fill = LiveTransferProbe.fill
    put_mask = LiveTransferProbe.put_mask

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (FUSION_TABLE,), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ALIASES, 0x20000, UC_PROT_READ | UC_PROT_WRITE)
        self.names, uses, defines = decode_aliases(image)
        for column, (offset, base, masks) in enumerate(((0x1A8, ALIASES, uses), (0x1C0, DEFINED_ALIASES, defines))):
            self.put(BUILDER + offset, "Q", base)
            for register, mask in masks.items():
                self.put_mask(base + 72 * register, WORDS + 0x80 * register + column * 0x40, mask)
        for table, slot, target in DISPATCH:
            self.put(table + slot, "Q", target)
        for address, callback in ((MEMSET, self.fill), (0x281280, self.allocate), (0x281290, self.release)):
            page = address & -0x1000
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        for site in (ADVANCE, UNKNOWN, SOURCE_OVERLAP, WRITE_OVERLAP, CALL_BOUNDARY, FUSED):
            self.machine.hook_add(UC_HOOK_CODE, self.note_scan, begin=site, end=site)

    def note_scan(self, uc, address, size, data):
        if address not in (FUSED, CALL_BOUNDARY) or uc.reg_read(UC_X86_REG_RAX) & 255:
            self.actions.append(address)


def compare(image):
    probe = RecoveryScanProbe(image)
    parents = superregisters(image)
    digest = hashlib.sha256()
    totals = Counter()

    def reg(name):
        return REGISTER, probe.names.index(name)

    def row(opcode, *operands):
        return Instruction(opcode, 0x21, 0xAC0, (*operands, (MARKER, 0), (IMMEDIATE, 13)))

    x1, x2, x3, x4 = (reg(f"XMM{index}") for index in range(1, 5))
    eax, rax = reg("EAX"), reg("RAX")
    label = SYMBOL, ARENA + 0xFF0
    nop = row("NOOP")
    low_read = row("VCVTTSS2SIrr", eax, x1)
    unrelated = row("VMULSSrr_Int", x4, x3, x3)
    memory = row("VCVTSI2SDrm", x4, x3, rax, (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, 40), (REGISTER, 0))
    compare_flags = row("CMP64ri32", rax, (IMMEDIATE, 32))
    cases = {
        "end": (), "low_read": (low_read,), "unrelated": (unrelated,), "memory": (memory,),
        "same_range_copy": (row("VMULSSrr", x1, x1, x4),),
        "narrower_or_same_range_copy": (row("VCVTSI2SDrr_Int", x1, x1, eax),),
        "copy_to_other_register": (row("VMULSSrr", x4, x1, x3),),
        "overwrite_original_source": (row("VMULSSrr", x2, x4, x3),),
        "overwrite_original_destination": (row("VMULSSrr", x1, x4, x3),),
        "multiple_reads_then_unknown": (low_read, unrelated, memory, nop),
        "call": (row("CALL64pcrel32", label), unrelated),
        "unknown": (nop, unrelated),
        "fused_compare_and_branch": (compare_flags, row("JCC_1", label, (IMMEDIATE, 4))),
        "unfused_compare": (compare_flags, unrelated),
        "terminal_compare": (compare_flags,),
    }
    for opcode, source, (name, following), first, spare, disabled in product(
        ("VCVTSI2SSrr", "VCVTSI2SDrr"), (x2, x1), cases.items(), ((), (low_read, unrelated, memory)),
        (0, 2), (False, True),
    ):
        selected = row(opcode, x1, source, eax)
        rows = (nop, selected, *first, *following)
        lanes = scalar_merge_source(opcode)
        replacement = replace_scalar_merge_source(selected, lanes, XMM15)
        restore = restore_vector_lanes(source[1], x1[1], lanes.begin, lanes.end, probe.xmm)
        site = next((i for i in range(2, len(rows))
                     if not can_delay_scalar_restore(rows[i], lanes, source[1], x1[1], parents)), len(rows))
        expected = (nop, replacement, *rows[2:site], *((restore,) if not disabled else ()), *rows[site:])
        accepted, seen, moved, actions = probe.attempt(rows, 1, lanes, spare, disabled)
        assert (accepted, seen, moved) == (True, expected, spare == 0 and not disabled), (
            opcode, name, source, first, spare, disabled, site, seen, expected, actions,
        )
        assert actions.count(ADVANCE) == site - 2, actions
        assert actions.count(FUSED) == (name == "fused_compare_and_branch"), (name, actions)
        assert actions.count(CALL_BOUNDARY) == (name == "call"), (name, actions)
        assert (0x36DB2D in actions) == (not disabled), actions
        digest.update(json.dumps((opcode, source, name, first, spare, disabled, seen, actions)).encode())
        totals["cases"] += 1
        totals["advanced_instructions"] += actions.count(ADVANCE)
        totals["reached_end"] += site == len(rows)
        totals["read_overlap_barriers"] += SOURCE_OVERLAP in actions
        totals["write_overlap_barriers"] += WRITE_OVERLAP in actions
        totals["unknown_opcode_barriers"] += UNKNOWN in actions
        totals["fused_compare_barriers"] += FUSED in actions
        totals["call_barriers"] += CALL_BOUNDARY in actions
        totals["insertions"] += not disabled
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
