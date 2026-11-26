"""Replay how Intel measures finalized function fragments using assembler labels."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R12, UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RBP, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_splitting import measure_function_fragments
from .audit_intel_branch_fixup import RANGES as FIXUP_RANGES
from .audit_intel_false_dep_lane_effects import LaneEffectsProbe
from .audit_intel_icp_index_vector import HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


MEASURE, MEASURED = 0x30083F, 0x300AD8
RANGES = {
    "measure_fragments_and_block_extents": (MEASURE, MEASURED),
    "read_assembler_symbol_offset": (0x30C260, 0x30C27B),
    "locate_first_fragment_block": (0x2C2C60, 0x2C2C6F),
    "locate_fragment_block_end": (0x2C2C70, 0x2C2C85),
    "symbol_layout_address": FIXUP_RANGES["symbol_layout_address"],
    "ensure_section_layout": FIXUP_RANGES["ensure_section_layout"],
}
ARENA, STACK = 0x5760000, 0x5770000
ASSEMBLER, LAYOUT, RESULT = (ARENA + offset for offset in (0, 0x200, 0x300))
SP, FRAME = STACK + 0x2000, STACK + 0x2100


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x300845, "call", "0x30c260"), (0x300858, "sub", "rbx, rax"), (0x3008CF, "sub", "r13, rax"),
        (0x3009E1, "add", "qword ptr [rsp + 0x68], r13"), (0x300A50, "mov", "dword ptr [r14 + 0x78], eax"),
        (0x300A59, "mov", "dword ptr [r13 + 0x7c], eax"), (0x300A72, "mov", "dword ptr [r14 + 0x7c], eax"),
        (0x300AB8, "and", "dword ptr [rcx + 8], 0xffffffef"),
        (0x30D1B5, "add", "rax, qword ptr [rbx + 0x18]"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, start_boundary="after assembler finalizes section layout", end_boundary="before emitter teardown",
                synthetic_inputs=["laid-out assembler sections, fragments and labels", "decoded block and fragment layouts",
                                  "runtime allocation and byte copy"])


class FragmentSizeProbe(LaneEffectsProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(STACK, 0x4000, UC_PROT_READ | UC_PROT_WRITE)

    def symbol(self, fragment, offset, flags):
        symbol = self.reserve(0x20)
        self.put(symbol, "QI12xQ", fragment, flags, offset)
        self.symbols.append((symbol, flags))
        return symbol

    def measure(self, labels, fragment_bases, flags):
        self.heap_cursor, self.allocations = HEAP, {}
        self.symbols = []
        groups, layout_blocks, delimiters = [], [], []
        fragments = self.reserve(8 * len(labels))
        pairs = self.reserve(16 * (len(labels) - 1)) if len(labels) > 1 else 0
        for i, ((begin, end, offsets), base) in enumerate(zip(labels, fragment_bases, strict=True)):
            record, section, fragment = (self.reserve(n) for n in (0x38, 0x38, 0x20))
            self.put(fragment + 8, "2Q", section, base)
            self.put(section + 0x30, "B", 4)
            first, last = (self.symbol(fragment, (position - base) & UNKNOWN_COUNT, flags) for position in (begin, end))
            delimiters.append((first, last))
            if i:
                self.put(pairs + 16 * (i - 1), "2Q", first, last)
            self.put(fragments + 8 * i, "Q", record)
            self.put(record, "Q3I", LAYOUT, i, len(layout_blocks), len(offsets))
            blocks = []
            for offset in offsets:
                block = self.reserve(0x100)
                symbol = self.symbol(fragment, (offset - base) & UNKNOWN_COUNT, flags)
                self.put(block + 0x70, "Q2I", symbol, 0xDEADBEEF, 0xDEADBEEF)
                blocks.append(block)
            layout_blocks.extend(blocks)
            groups.append(tuple(blocks))
        entries = self.reserve(8 * len(layout_blocks)) if layout_blocks else 0
        if entries:
            self.put(entries, f"{len(layout_blocks)}Q", *layout_blocks)
        self.put(LAYOUT, "Q2IQ2I", fragments, len(labels), len(labels), entries, len(layout_blocks), len(layout_blocks))
        symbol_table = self.reserve(8 * len(self.symbols))
        self.put(symbol_table, f"{len(self.symbols)}Q", *(symbol for symbol, _ in self.symbols))
        self.put(ASSEMBLER + 0x38, "Q2I", symbol_table, len(self.symbols), len(self.symbols))
        self.put(FRAME - 0x30, "Q", RESULT)
        self.put(FRAME - 0x80, "Q", LAYOUT)
        self.put(FRAME + 0x110, "Q2I", pairs, len(labels) - 1, len(labels) - 1)
        self.put(SP + 0x78, "Q", ASSEMBLER)
        first, last = delimiters[0]
        for register, value in ((UC_X86_REG_RSP, SP), (UC_X86_REG_RBP, FRAME), (UC_X86_REG_R14, ASSEMBLER),
                                (UC_X86_REG_R12, last), (UC_X86_REG_R15, first), (UC_X86_REG_RSI, 0)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(MEASURE, MEASURED, count=200_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == MEASURED
        assert all(self.get(symbol, "QI") == (0, status & ~0x10) for symbol, status in self.symbols)
        hot, cold = self.get(RESULT, "2Q")
        return hot, cold, tuple(tuple(self.get(block + 0x78, "2I") for block in group) for group in groups)


def compare(image):
    probe = FragmentSizeProbe(image)
    digest = hashlib.sha256()
    totals = Counter(cases=0, fragments=0, cold_fragments=0, block_ranges=0, empty_fragments=0, truncated_ranges=0)
    fixtures = (
        ((0, 0, ()),), ((19, 25, (19,)),), ((0, 24, (0, 5, 19)),),
        ((0, 14, (0, 3, 3, 11)), (0, 9, (0, 2)), (5, 11, (5, 7))),
        ((0, 6, ()), (0, 0, ()), (5, 19, (5, 8, 10)), (0, 0, ())),
        tuple((30 * i, 30 * i + 25, (30 * i, 30 * i + 3, 30 * i + 22)) for i in range(9)),
        ((0x100000020, 0x1000009A0, (0x100000020, 0x100000040)), (0, 0x100000045, (0, 0x100000013))),
    )
    for (number, labels), base, flags in product(enumerate(fixtures), (0, 3, 0x20, 0x100000000), (0x1000, 0x1010, 0x1110)):
        fragment_bases = tuple(base * (i + 1) for i in range(len(labels)))
        actual = probe.measure(labels, fragment_bases, flags)
        expected = measure_function_fragments(labels)
        assert actual == expected, (number, base, flags, actual, expected)
        totals["cases"] += 1
        totals["fragments"] += len(labels)
        totals["cold_fragments"] += len(labels) - 1
        totals["block_ranges"] += sum(len(offsets) for _, _, offsets in labels)
        totals["empty_fragments"] += sum(not offsets for _, _, offsets in labels)
        totals["truncated_ranges"] += sum(sum(offset > 0xFFFFFFFF for offset in offsets) for _, _, offsets in labels)
        digest.update(json.dumps((number, base, flags, actual)).encode())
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
