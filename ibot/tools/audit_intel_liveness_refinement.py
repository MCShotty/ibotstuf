"""Replay Intel's refinement of native block and instruction liveness."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RIP, UC_X86_REG_RSP

from ibot.reference.liveness import refine_live_registers
from .audit_intel_icp_index_vector import HEAP, HEAP_SIZE
from .audit_intel_icp_jump_registers import REG_CLASS, REG_CLASS_TABLE, register_candidates
from .audit_intel_icp_jump_validation import ENTRY_SP, RETURN
from .audit_intel_icp_live_solver import BLOCKS, FIXTURES, GRAPHS, INSTRUCTIONS, POSITION
from .audit_intel_icp_live_transfer import ANALYSIS, BC, REGISTER_COUNT, WORD_COUNT, words
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_register_aliases import MRI, RegisterAliasProbe
from .audit_intel_x86_shortening import VTABLE, map_ranges


REFINE, ONE_POSITION, GET_INSTRUCTION_MASK = 0x369AE0, 0x334880, 0x3347F0
MANAGER = FIXTURES + 0x3B00
RANGES = {
    "refine_every_block_and_instruction": (REFINE, 0x369E16),
    "refine_one_liveness_position": (ONE_POSITION, 0x334B5E),
    "get_or_create_instruction_live_in_mask": (GET_INSTRUCTION_MASK, 0x33487F),
    "read_general_register_class": (0x3A1080, 0x3A108B),
}


def class_mask(image):
    pointer, = struct.unpack("<Q", read_rva(image, REG_CLASS + 8, 8))
    start = pointer - image.OPTIONAL_HEADER.ImageBase
    size, = struct.unpack("<H", read_rva(image, REG_CLASS + 0x16, 2))
    return start, read_rva(image, start, size)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x369B57, "call", "0x334880"), (0x369B77, "call", "0x3347f0"),
        (0x369BA7, "call", "qword ptr [rax + 0x550]"), (0x369C1C, "mov", "edx, dword ptr [rax + rcx*8 + 4]"),
        (0x369C91, "btr", "r13, rax"), (0x369D31, "call", "0x784180"), (0x369D98, "call", "0x30e0b0"),
        (0x3348DA, "call", "0x335350"), (0x3348ED, "call", "0x3347f0"),
        (0x334A10, "btr", "r11, rax"), (0x334AB5, "call", "0x784180"),
        (0x334B15, "call", "0x30e0b0"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    start, data = class_mask(image)
    return dict(ranges=ranges, register_class=REG_CLASS, membership_bits_rva=start,
                membership_sha256=hashlib.sha256(data).hexdigest(), solver="icp-live-solver.json",
                aliases="x86-register-aliases.json",
                fixtures=["decoded CFGs and native solver results, with optional supplied bit patterns",
                          "runtime allocation and annotation ownership"])


class LivenessRefinementProbe(RegisterAliasProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        start, data = class_mask(image)
        map_ranges(self.machine, image, ((REG_CLASS, REG_CLASS + 0x20), (start, start + len(data))),
                   UC_PROT_READ, reuse_pages=True)
        self.put(REG_CLASS + 8, "Q", start)
        self.put(VTABLE + 0x550, "Q", RANGES["read_general_register_class"][0])
        self.full_width = frozenset(i for i in range(len(data) * 8) if data[i // 8] & (1 << (i % 8)))
        assert self.full_width == frozenset(register_candidates(image)[1])
        self.build()
        self.put(BC + 0x3F0, "Q", MRI)
        self.put(MRI + 0x18, "Q", REG_CLASS_TABLE)
        self.subregisters = {i: aliases - {i} for i, aliases in self.def_aliases.items()}

    def prepare_masks(self, graph, order):
        self.solve(graph, order)
        self.put(BC + 0x3F0, "Q", MRI)
        self.put(MANAGER, "Q", ANALYSIS)
        return tuple((kind, pointer, self.read_state(kind, pointer))
                     for block, (code, _) in enumerate(graph)
                     for kind, pointer in ((0, BLOCKS + 0x100 * block),
                                           *((1, INSTRUCTIONS + 0x80 * block + 0x20 * row) for row in range(len(code)))))

    def reserve(self, size):
        if self.heap_cursor < HEAP + HEAP_SIZE:
            assert self.heap_cursor + size <= HEAP + HEAP_SIZE
        return super().reserve(size)

    def bits(self, address):
        data, count, capacity = self.get(address, "QII")
        assert self.get(address + 0x40, "I") == (REGISTER_COUNT,) and count == WORD_COUNT <= capacity
        raw = self.get(data, f"{WORD_COUNT}Q")
        return frozenset(register for register in range(REGISTER_COUNT) if raw[register // 64] & (1 << (register % 64)))

    def set_bits(self, address, mask):
        self.put(self.get(address, "Q")[0], f"{WORD_COUNT}Q", *words(mask))

    def model(self, mask):
        return refine_live_registers(mask, REGISTER_COUNT, self.full_width, self.subregisters, self.use_aliases)

    def refine_function(self):
        self.put(ENTRY_SP, "Q", RETURN)
        self.machine.reg_write(UC_X86_REG_RSP, ENTRY_SP)
        self.machine.reg_write(UC_X86_REG_RCX, ANALYSIS)
        self.machine.emu_start(REFINE, RETURN, count=2_000_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN


def compare(image):
    probe = LivenessRefinementProbe(image)
    totals, examples = Counter(), []
    graph = GRAPHS["straight_line"]
    for register in range(REGISTER_COUNT):
        block, instruction = probe.prepare_masks(graph, tuple(range(len(graph))))[:2]
        assert (block[0], instruction[0]) == (0, 1)
        for kind, pointer, mask in (block, instruction):
            probe.set_bits(mask, (register,))
            probe.put(POSITION, "B7xQ", kind, pointer)
            probe.invoke(ONE_POSITION, MANAGER, POSITION)
            actual = probe.bits(mask)
            assert actual == probe.model({register}), (register, kind, actual, probe.model({register}))
            totals.update(single_register_positions=1, singleton_masks_changed=actual != {register})
            if kind == 1 and probe.names[register] in ("RAX", "EAX", "RSP", "EFLAGS", "XMM0"):
                examples.append(dict(register=probe.names[register], after=[probe.names[i] for i in sorted(actual)]))
    raw_masks = {
        "native": None,
        "no_live_registers": frozenset(),
        "only_full_width_gprs": probe.full_width,
        "registers_across_classes": frozenset(probe.names.index(name) for name in ("RAX", "CL", "R9D", "XMM4", "EFLAGS")),
        "all_live_registers": frozenset(range(REGISTER_COUNT)),
    }
    for (name, graph), reverse, (mask_style, mask) in product(GRAPHS.items(), (False, True), raw_masks.items()):
        order = tuple(range(len(graph))) if not reverse else tuple(reversed(range(len(graph))))
        records = probe.prepare_masks(graph, order)
        if mask is not None:
            for _, _, address in records:
                probe.set_bits(address, mask)
        before = tuple(probe.bits(address) for _, _, address in records)
        probe.refine_function()
        for (kind, pointer, address), old in zip(records, before, strict=True):
            actual = probe.bits(probe.read_state(kind, pointer))
            expected = probe.model(old)
            assert actual == expected, (name, reverse, mask_style, kind, pointer, actual ^ expected)
            assert probe.read_state(kind, pointer) == address
            totals.update(block_masks=kind == 0, instruction_masks=kind == 1,
                          bits_cleared=len(old - actual), aliases_added=len(actual - old))
        totals.update(function_replays=1, original_solver_profiles=mask is None)
    return dict(totals=dict(totals), examples=examples)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
