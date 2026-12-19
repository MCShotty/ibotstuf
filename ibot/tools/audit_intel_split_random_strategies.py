"""Replay Intel's random and one-fragment-per-block splitting strategies."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI

from ibot.reference.function_splitting import SPLIT_RANDOM_MODULUS, assign_random_fragments
from .audit_intel_icp_index_vector import IndexVectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


SEED, INIT, INITIALIZED = 0x22290E0, 0x37B83D, 0x37B869
STRATEGIES = {"random2": (0x1B6EAF0, 0x37F100), "randomN": (0x1B6EB10, 0x37F280), "all": (0x1B6EB30, 0x37F650)}
RANGES = {
    "default_random_seed": (0x231CEB, 0x231CF5),
    "normalize_random_seed": (INIT, INITIALIZED),
    "choose_one_split_point": (0x37F100, 0x37F172),
    "uniform_signed_interval": (0x37F180, 0x37F280),
    "shuffle_and_select_split_points": (0x37F280, 0x37F64B),
    "separate_every_block": (0x37F650, 0x37F679),
    "uniform_unsigned_range": (0x3808B0, 0x380AAB),
    "generate_uniform_multiply": (0x380AB0, 0x380B7C),
    "compare_unsigned_cut_points": (0x3810E0, 0x3810F9),
}
ARENA, QSORT = 0x57B0000, 0x170B1F0


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    assert rip_target(instructions[0x231CEB], 0) == SEED
    assert instructions[0x231CEB].operands[1].imm == 42
    assert rip_target(instructions[0x37B842], 1) == SEED
    for mode, (table, assign) in STRATEGIES.items():
        _, admit, compact, method = (value - base for value in struct.unpack("<4Q", read_rva(image, table, 32)))
        assert (admit, compact, method) == (0x27F020, 0x274520 if mode == "all" else 0x27F020, assign)
    for site, mnemonic, operands in (
        (0x37F141, "call", "0x37f180"), (0x37F2D4, "call", "0x37f180"),
        (0x37F492, "imul", "rdx, rcx, 0x41a7"), (0x37F4CC, "or", "r8, r10"),
        (0x37F5AE, "call", "0x170b1f0"), (0x37F61D, "mov", "dword ptr [rax + 0xbc], edx"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, strategies=STRATEGIES, seed_default=42,
                synthetic_inputs=["decoded block order and existing fragment IDs", "CRT sort of unsigned cut points",
                                  "runtime allocation and byte copy"])


class SplitStrategyProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1B6EBD0, 0x1B6EBE0), (0x215BE80, 0x215BE84), (QSORT, QSORT + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(SEED & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(QSORT, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.sort, begin=QSORT, end=QSORT)

    def sort(self, uc, address, size, data):
        base, count, width, comparator = (uc.reg_read(register) for register in
                                          (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9))
        assert 1 < count < 256 and width == 4 and comparator == 0x3810E0
        cuts = self.get(base, f"{count}I")
        assert len(set(cuts)) == count and min(cuts) > 0
        self.put(base, f"{count}I", *sorted(cuts))
        self.sorted_cuts += count

    def reset(self, seed):
        self.put(SEED, "I", seed)
        self.machine.reg_write(UC_X86_REG_RSI, 1)
        self.machine.reg_write(UC_X86_REG_R9, ARENA)
        self.machine.emu_start(INIT, INITIALIZED, count=64)
        assert self.machine.reg_read(UC_X86_REG_RIP) == INITIALIZED
        return self.get(ARENA + 8, "I")[0]

    def assign(self, strategy, previous):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.sorted_cuts = 0
        blocks = tuple(self.reserve(0x100) for _ in previous)
        pointers = self.reserve(8 * len(blocks))
        self.put(pointers, f"{len(blocks)}Q", *blocks)
        for block, fragment in zip(blocks, previous, strict=True):
            self.put(block + 0xBC, "I", fragment)
        self.call(STRATEGIES[strategy][1], ((UC_X86_REG_RCX, ARENA), (UC_X86_REG_RDX, pointers),
                                          (UC_X86_REG_R8, pointers + 8 * len(blocks))), count=180_000)
        labels = tuple(self.get(block + 0xBC, "I")[0] for block in blocks)
        return labels, self.get(ARENA + 8, "I")[0]


def compare(image):
    probe = SplitStrategyProbe(image)
    digest = hashlib.sha256()
    totals = Counter(cases=0, reseeds=0, compared_labels=0, random2=0, randomN=0, all=0, sorted_cut_points=0)
    for strategy, count, seed, prior in product(
        STRATEGIES, (1, 2, 3, 6, 16, 17, 33, 64, 129),
        (0, 1, 2, 42, 274, 1024, SPLIT_RANDOM_MODULUS - 1, SPLIT_RANDOM_MODULUS, SPLIT_RANDOM_MODULUS + 1, 0xFFFFFFFF),
        (0, 1, 2),
    ):
        state = seed % SPLIT_RANDOM_MODULUS or 1
        assert probe.reset(seed) == state
        totals["reseeds"] += 1
        for repeat in range(3):
            previous = tuple(0 if not prior else (i + repeat) % (2 + prior) for i in range(count))
            expected = (tuple(range(count)), state) if strategy == "all" else assign_random_fragments(strategy, previous, state)
            actual = probe.assign(strategy, previous)
            assert actual == expected, (strategy, count, seed, repeat, prior, state, actual, expected)
            _, state = expected
            totals["cases"] += 1
            totals[strategy] += 1
            totals["compared_labels"] += count
            totals["sorted_cut_points"] += probe.sorted_cuts
            digest.update(json.dumps((strategy, count, seed, repeat, prior, actual)).encode())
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
