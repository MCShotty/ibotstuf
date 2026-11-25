"""Replay Intel's merge of successor live-register states in the CFG solver."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RBP, UC_X86_REG_RIP,
    UC_X86_REG_RSI, UC_X86_REG_RSP,
)

from .audit_intel_icp_builders import VTABLE
from .audit_intel_icp_index_vector import IMMEDIATE, LOCATION, MARKER
from .audit_intel_icp_jump_registers import EFLAGS
from .audit_intel_icp_jump_validation import ENTRY_SP
from .audit_intel_icp_live_state import RANGES as LOOKUP_RANGES, STATE_TAG
from .audit_intel_icp_live_transfer import ANALYSIS, BLOCK, REGISTER_COUNT, LiveTransferProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


MERGE, FINISH = 0x35DFC4, 0x35E075
EH_TEST = 0x39A1E0
PLAIN_CALLBACK, EH_CALLBACK = 0x1B6E960, 0x1B6E930
CALLBACKS = {PLAIN_CALLBACK: (0x361AB0, 0x361AD0), EH_CALLBACK: (0x361A10, 0x361A30)}
CALLBACK_DELETE = 0x28D4B0
RANGES = {
    "select_and_merge_successors": (MERGE, FINISH),
    "visit_active_successors": (0x821AC0, 0x821B9D),
    "clone_and_call_plain_visitor": (0x361AB0, 0x361B06),
    "clone_and_call_eh_visitor": (0x361A10, 0x361A9F),
    "destroy_inline_visitor": (CALLBACK_DELETE, 0x28D4BF),
    "has_exception_handler": (EH_TEST, 0x39A22D),
    "read_live_out_state": LOOKUP_RANGES["read_live_out_state"],
    "get_live_in_annotation": LOOKUP_RANGES["get_live_in_annotation"],
}
FRAME, SP = ENTRY_SP - 0x1D8, ENTRY_SP - 0x2D8
FIXTURES = 0x1410000
EDGES, SUCCESSORS, INSTRUCTIONS, OPERANDS, OWNERS, NODE_HEAD, BUCKET, NODES, MASKS = (
    FIXTURES + offset for offset in (0, 0x100, 0x500, 0x600, 0x800, 0xA00, 0xA40, 0xB00, 0x1000)
)
NEEDED_PAGES = (0x28D000, 0x335000, 0x35D000, 0x361000, 0x821000)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, (clone, visit) in CALLBACKS.items():
        assert rip_target(instructions[clone], 1) == table
        slots = tuple(value - base for value in struct.unpack("<5Q", read_rva(image, table, 40)))
        assert (slots[0], slots[2], slots[4]) == (clone, visit, CALLBACK_DELETE)
    assert struct.unpack("<Q", read_rva(image, VTABLE + 0x5C0, 8))[0] == base + EH_TEST
    for site, mnemonic, operands in (
        (0x35DFC4, "cmp", "dword ptr [r14 + 0x50], 0"),
        (0x35DFCB, "cmp", "byte ptr [r14 + 0xb0], 0"),
        (0x821ADF, "mov", "eax, dword ptr [rcx + 0x30]"),
        (0x821B03, "cmp", "byte ptr [rax + 0xc1], 0"),
        (0x821B24, "mov", "byte ptr [rsp + 0x20], 1"),
        (0x821B29, "mov", "qword ptr [rsp + 0x28], rcx"),
        (0x821B35, "mov", "qword ptr [rsp + 0x28], rax"),
        (0x361A8F, "call", "0x30e0b0"), (0x361AFB, "call", "0x30e0b0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, callbacks=CALLBACKS,
                synthetic_inputs=["CFG block objects", "successor states", "initial live-out mask", "CRT services"])


class LiveSuccessorProbe(LiveTransferProbe):
    def __init__(self, image):
        super().__init__(image)
        for page in NEEDED_PAGES:
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for start, end in RANGES.values():
            self.machine.mem_write(start, read_rva(image, start, end - start))
        map_ranges(self.machine, image, tuple((table, table + 40) for table in CALLBACKS), UC_PROT_READ)
        self.put(VTABLE + 0x5C0, "Q", EH_TEST)
        self.machine.mem_map(FIXTURES, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        for table, (_, visit) in CALLBACKS.items():
            self.put(table + 0x10, "Q", visit)
            self.put(table + 0x20, "Q", CALLBACK_DELETE)
            self.machine.hook_add(UC_HOOK_CODE, self.note_visitor, begin=visit, end=visit)
        self.machine.hook_add(UC_HOOK_CODE, self.note_eh_test, begin=EH_TEST, end=EH_TEST)

    def note_visitor(self, uc, address, size, data):
        self.visitors.append(address)

    def note_eh_test(self, uc, address, size, data):
        self.eh_checks += 1

    def seed_successors(self, states, active_mask, empty_mask):
        self.put(ANALYSIS + 8, "IB", STATE_TAG, 1)
        self.put(ANALYSIS + 0x30, "Q", NODE_HEAD)
        self.put(ANALYSIS + 0x40, "Q", BUCKET)
        self.put(ANALYSIS + 0x58, "Q", 0)
        self.put(BUCKET, "QQ", NODES + 0x80 * (len(states) - 1), NODES)
        for i, state in enumerate(states):
            successor = SUCCESSORS + 0x100 * i
            inst = INSTRUCTIONS + 0x20 * i
            owner = OWNERS + 0x80 * i
            node = NODES + 0x80 * i
            empty = bool(empty_mask & (1 << i))
            live = MASKS + 0x80 * i
            self.put(successor, "QQ", inst, inst if empty else inst + 0x20)
            self.put(successor + 0xC1, "B", int(bool(active_mask & (1 << i))))
            following = NODE_HEAD if i + 1 == len(states) else node + 0x80
            self.put(node + 8, "QQ", following, successor)
            # Different values detect a mix-up between live-in and live-out.
            opposite = {1} if state else {2}
            self.put_mask(node + 0x18, live, state if empty else opposite)
            self.put_mask(owner + 8, live + 0x40, opposite if empty else state)
            self.prepare_instruction(inst, OPERANDS + 0x40 * i, 0xB04,
                                     ((MARKER, 0), (IMMEDIATE, (STATE_TAG << 56) | owner)))

    def merge(self, edges, states, initial, active_mask, empty_mask, throwing, landing):
        self.setup_analysis(False)
        self.seed_successors(states, active_mask, empty_mask)
        self.put(BLOCK + 0x28, "QII", EDGES, len(edges), len(edges))
        self.put(BLOCK + 0x50, "I", int(throwing))
        self.put(BLOCK + 0xB0, "B", int(landing))
        for i, target in enumerate(edges):
            self.put(EDGES + 8 * i, "Q", SUCCESSORS + 0x100 * target)
        self.put_mask(FRAME + 0x80, MASKS + 0x400, initial)
        self.visitors, self.eh_checks = [], 0
        for register, value in (
            (UC_X86_REG_RSP, SP), (UC_X86_REG_RBP, FRAME), (UC_X86_REG_R14, BLOCK),
            (UC_X86_REG_R13, ANALYSIS), (UC_X86_REG_R12, 0),
            (UC_X86_REG_RSI, PLAIN_CALLBACK), (UC_X86_REG_R15, EH_CALLBACK),
        ):
            self.machine.reg_write(register, value)
        self.machine.emu_start(MERGE, FINISH, count=30000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == FINISH
        active = [target for target in edges if active_mask & (1 << target)]
        expected = set(initial).union(*(states[target] for target in active))
        self.check_mask(FRAME + 0x80, expected)
        has_eh = throwing or landing
        assert self.visitors == [CALLBACKS[EH_CALLBACK if has_eh else PLAIN_CALLBACK][1]] * len(active)
        assert self.eh_checks == sum(1 for target in active if has_eh and not (empty_mask & (1 << target)))
        assert self.get(FRAME + 0x68, "Q") == (0,)


def compare(probe):
    counts = dict(plain_visitor=0, eh_visitor=0)
    states = ({7}, {8, EFLAGS}, {65, 129}, {129, REGISTER_COUNT - 1})
    edge_sets = ((), (0,), (1, 2), (2, 2, 3), (0, 1, 2, 3), (3, 2, 1, 0))
    options = product((False, True), repeat=2)
    for (throwing, landing), edges, initial, (active, empty) in product(
        options, edge_sets, ((), (64,), (8, EFLAGS)), ((15, 0), (15, 15), (5, 10), (10, 5), (0, 15)),
    ):
        probe.merge(edges, states, initial, active, empty, throwing, landing)
        counts["eh_visitor" if throwing or landing else "plain_visitor"] += 1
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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(LiveSuccessorProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
