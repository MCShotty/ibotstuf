"""Replay the original liveness worklist's change detection and predecessor scheduling."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RDI,
    UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP,
)

from .audit_intel_icp_live_successors import FRAME, SP
from .audit_intel_icp_live_transfer import ANALYSIS, BLOCK, FIXTURES, REGISTER_COUNT, WORD_COUNT, LiveTransferProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva


BLOCK_COMPARE, INNER_WALK, FINISH = 0x35E08D, 0x35E2C2, 0x35E632
ENTRY_COMPARE, ENTRY_MARKED, NONEMPTY_QUEUE = 0x35E3DE, 0x35E436, 0x35E460
RANGES = {
    "compare_block_live_out": (BLOCK_COMPARE, 0x35E0EC),
    "schedule_from_empty_block": (0x35E0EC, INNER_WALK),
    "compare_instruction_live_in": (ENTRY_COMPARE, ENTRY_MARKED),
    "schedule_from_nonempty_block": (NONEMPTY_QUEUE, FINISH),
    "grow_worklist": (0x2AA090, 0x2AA22E),
}
BLOCK_NODE, BLOCK_RESULT, ENTRY_STATE, NORMAL, EXCEPTION, FIRST_INST = (
    FIXTURES + offset for offset in (0x700, 0x7A0, 0x800, 0x900, 0x980, 0xA00)
)
WORKLIST = SP + 0x20
MASK_BYTES = WORD_COUNT * 8


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x35E0B1, "call", "0x172c660"), (0x35E0C4, "mov", "r12b, 1"),
        (0x35E0C7, "call", "0x2777c0"), (0x35E0F1, "test", "r12b, r12b"),
        (0x35E41C, "cmp", "r15, rdi"), (0x35E432, "cmove", "r12d, eax"),
        (0x35E465, "test", "r12b, r12b"), (0x35E46E, "mov", "rbx, qword ptr [r14 + 0x18]"),
        (0x35E556, "mov", "rbx, qword ptr [r14 + 0x48]"),
        (0x35E4BA, "call", "0x2aa090"), (0x35E59B, "call", "0x2aa090"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, synthetic_inputs=["block and instruction state", "predecessor vectors", "deque entries"])


class WorklistProbe(LiveTransferProbe):
    max_fill = 0x100

    def __init__(self, image):
        super().__init__(image)
        for start, end in RANGES.values():
            self.machine.mem_write(start, read_rva(image, start, end - start))

    def owned_mask(self, address, registers):
        self.put_mask(address, self.reserve(MASK_BYTES), registers)

    def init_worklist(self, offset, pending):
        capacity = 8
        array = self.reserve(capacity * 8)
        self.put(WORKLIST, "5Q", 0, array, capacity, offset, len(pending))
        for i, value in enumerate(pending):
            position = (offset + i) % (capacity * 2)
            slot = array + 8 * (position // 2)
            group, = self.get(slot, "Q")
            if not group:
                group = self.reserve(16)
                self.put(slot, "Q", group)
            self.put(group + 8 * (position % 2), "Q", value)
        return capacity

    def read_worklist(self):
        _, buckets, capacity, offset, size = self.get(WORKLIST, "5Q")
        pending = []
        for i in range(size):
            position = (offset + i) % (2 * capacity)
            group, = self.get(buckets + 8 * (position // 2), "Q")
            pending.append(self.get(group + 8 * (position % 2), "Q")[0])
        return tuple(pending), capacity

    def run_segment(self, start, end, registers):
        for register, value in registers:
            self.machine.reg_write(register, value)
        self.machine.emu_start(start, end, count=30000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == end, hex(start)

    def mark_instruction_change(self, *, first, changed, before):
        old = (7,)
        current = (8, REGISTER_COUNT - 1) if changed else old
        self.owned_mask(ENTRY_STATE, old)
        self.owned_mask(FRAME + 0x110, current)
        self.run_segment(ENTRY_COMPARE, ENTRY_MARKED, (
            (UC_X86_REG_RSI, ENTRY_STATE), (UC_X86_REG_RDI, FIRST_INST),
            (UC_X86_REG_R15, FIRST_INST if first else FIRST_INST + 0x20),
        ))
        assert self.machine.reg_read(UC_X86_REG_R12) & 0xFF == int(before or (changed and first))
        self.check_mask(ENTRY_STATE, current)

    def schedule(self, *, shape, block_changes, entry_changes, other_changes, regular, exceptional, offset, size):
        self.setup_analysis(False)
        pending = tuple(0x2500 + i * 0x20 for i in range(size))
        capacity = self.init_worklist(offset, pending)
        self.put(SP + 0x60, "Q", BLOCK)
        self.put(SP + 0x70, "Q", ANALYSIS)
        self.put(BLOCK, "QQ", FIRST_INST, FIRST_INST + shape * 0x20)
        self.put(BLOCK + 0x18, "QII", NORMAL, len(regular), len(regular))
        self.put(BLOCK + 0x48, "QII", EXCEPTION, len(exceptional), len(exceptional))
        self.put(NORMAL, f"{len(regular)}Q", *regular)
        self.put(EXCEPTION, f"{len(exceptional)}Q", *exceptional)
        self.put(BLOCK_RESULT, "Q", BLOCK_NODE)
        previous = (64, 129)
        new = (64, 129, REGISTER_COUNT - 1) if block_changes else previous
        self.owned_mask(BLOCK_NODE + 0x18, previous)
        self.owned_mask(FRAME + 0x80, new)
        self.run_segment(BLOCK_COMPARE, INNER_WALK if shape else FINISH, (
            (UC_X86_REG_RAX, BLOCK_RESULT), (UC_X86_REG_RSP, SP), (UC_X86_REG_RBP, FRAME),
            (UC_X86_REG_R14, BLOCK), (UC_X86_REG_R13, ANALYSIS), (UC_X86_REG_R12, 0),
        ))
        self.check_mask(BLOCK_NODE + 0x18, new)
        if shape:
            assert self.machine.reg_read(UC_X86_REG_R12) & 0xFF == int(block_changes)
            if shape == 2:
                self.mark_instruction_change(first=False, changed=other_changes, before=block_changes)
            self.mark_instruction_change(first=True, changed=entry_changes, before=block_changes)
            self.run_segment(NONEMPTY_QUEUE, FINISH, ((UC_X86_REG_R14, BLOCK),))
        expected = pending + (regular + exceptional if block_changes or entry_changes else ())
        observed, new_capacity = self.read_worklist()
        assert observed == expected
        return new_capacity > capacity


def compare(probe):
    patterns = (
        ((), ()), ((0x2000,), ()), ((), (0x2200,)),
        ((0x2000, 0x2100, 0x2000), (0x2100, 0x2300, 0x2200)),
    )
    change_cases = ((0, False, False), (1, False, False), (1, True, False),
                    (2, False, True), (2, True, True))
    counts = dict(empty_block=0, nonempty_block=0, grew_worklist=0)
    for (shape, entry, other), block, (regular, exceptional), offset, size in product(
        change_cases, (False, True), patterns, (0, 1, 14, 15), (0, 6, 13),
    ):
        if probe.schedule(shape=shape, block_changes=block, entry_changes=entry, other_changes=other,
                          regular=regular, exceptional=exceptional, offset=offset, size=size):
            counts["grew_worklist"] += 1
        counts["nonempty_block" if shape else "empty_block"] += 1
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(WorklistProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
