"""Replay Intel's default x86 cold-block splitting and size gate."""

import argparse
from collections import Counter
import hashlib
from itertools import groupby, product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_GS_BASE, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_splitting import cold_split_fragments, cold_split_profile_eligible, cold_split_size_improves
from .audit_intel_ext_tsp_inputs import RANGES as EXT_TSP_RANGES
from .audit_intel_false_dep_lane_effects import LaneEffectsProbe
from .audit_intel_icp_call_candidates import RANGES as ABI_RANGES
from .audit_intel_layout_modes import QUALITY_ONE, SPLIT_STRATEGY
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


SPLIT, MEASURE, LAYOUT_SET = 0x37A1F0, 0x300160, 0x2C3420
RELEASE = 0x281290
STRATEGY_TABLE = 0x1B6EAB0
ALIGNMENT, THRESHOLD, REORDER, VERBOSITY = 0x220A020, 0x220A100, 0x2209E58, 0x2218340
DEFAULT_ALIGNMENT, DEFAULT_THRESHOLD = 2, 0
ARENA, STACK = 0x5740000, 0x5750000
FUNCTION, CONTEXT, FORMAT, STRATEGY, METRICS, TLS = (ARENA + offset for offset in (0, 0x1000, 0x1800, 0x1900, 0x1A00, 0x1B00))
RANGES = {
    "split_cold_function": (SPLIT, 0x37AAAF),
    "require_complete_profile": (0x37BCD0, 0x37BD4C),
    "assign_cold_fragment": (0x37BD50, 0x37BD81),
    "compact_fragment_numbers": (0x27F020, 0x27F023),
    "install_fragment_layout": (LAYOUT_SET, 0x2C36AF),
    "append_fragment": (0x2C2DE0, 0x2C2E81),
    "assign_layout_ordinals": EXT_TSP_RANGES["assign_fragment_ids_and_ordinals"],
    "probe_stack_pages": ABI_RANGES["check_stack_pages"],
    "compare_layout_rows": (0x172C660, 0x172C727),
    "default_strategy": (0x213683, 0x21368A),
    "default_alignment": (0x2130DB, 0x2130E5),
    "default_size_threshold": (0x21330B, 0x213315),
    "default_layout_reorder": (0x212F38, 0x212F3F),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, option, value in ((0x213683, SPLIT_STRATEGY, 0), (0x2130DB, ALIGNMENT, DEFAULT_ALIGNMENT),
                                (0x21330B, THRESHOLD, DEFAULT_THRESHOLD), (0x212F38, REORDER, 0)):
        assert rip_target(instructions[site], 0) == option and instructions[site].operands[1].imm == value
    for site, mnemonic, operands in (
        (0x37A23A, "call", "qword ptr [rax + 8]"), (0x37A3A9, "mov", "byte ptr [rax + 0xc0], r12b"),
        (0x37A497, "call", "qword ptr [rax + 0x18]"), (0x37A637, "mov", "dword ptr [r8 + 0xbc], eax"),
        (0x37A64E, "call", "qword ptr [rax + 0x10]"), (0x37A6BE, "call", "0x2c3420"),
        (0x37A7B5, "call", "0x300160"), (0x37A81D, "ja", "0x37aa09"), (0x37A9D7, "mov", "dword ptr [rdx + 0xbc], r12d"),
        (0x37AA02, "call", "0x2c3420"), (0x37AA09, "lock add", "qword ptr [rsi + 0x10], rbx"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    entries = struct.unpack("<4Q", read_rva(image, STRATEGY_TABLE, 32))
    assert tuple(pointer - image.OPTIONAL_HEADER.ImageBase for pointer in entries[1:]) == (0x37BCD0, 0x27F020, 0x37BD50)
    return dict(ranges=ranges, defaults=dict(strategy=0, alignment=DEFAULT_ALIGNMENT, size_threshold=DEFAULT_THRESHOLD, reorder=False),
                synthetic_inputs=["x86 function profiles and block layout", "pre- and post-split emitted byte counts",
                                  "runtime allocation and byte copy"])


class ColdSplitProbe(LaneEffectsProbe):
    stack_pointer = STACK + 0x7808

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((STRATEGY_TABLE, STRATEGY_TABLE + 32), (QUALITY_ONE, QUALITY_ONE + 4),
                                         (MEASURE, MEASURE + 1), (RELEASE, RELEASE + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        entries = struct.unpack("<4Q", read_rva(image, STRATEGY_TABLE, 32))
        self.put(STRATEGY_TABLE, "4Q", *(value - image.OPTIONAL_HEADER.ImageBase for value in entries))
        self.machine.mem_map(ARENA, 0x3000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(STACK, 0x8000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(TLS + 0x10, "Q", STACK)
        self.machine.reg_write(UC_X86_REG_GS_BASE, TLS)
        for address in (ALIGNMENT, THRESHOLD, REORDER, VERBOSITY):
            page = address & -0x1000
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(FUNCTION + 0xA0, "Q", CONTEXT)
        self.put(CONTEXT + 0x380, "Q", FORMAT)
        self.put(FORMAT + 0x20, "I", 0x26)
        self.put(STRATEGY, "Q", STRATEGY_TABLE)
        for address, callback in ((MEASURE, self.measure), (RELEASE, self.release)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def measure(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == CONTEXT and uc.reg_read(UC_X86_REG_R8) == FUNCTION
        assert uc.reg_read(UC_X86_REG_R9) & 0xFF == 1 and self.measurements < 2
        output = uc.reg_read(UC_X86_REG_RDX)
        self.put(output, "2Q", *self.sizes[self.measurements])
        self.measurements += 1
        uc.reg_write(UC_X86_REG_RAX, output)

    def prepare_function(self, counts, flags, previous, samples, quality, *, function=FUNCTION):
        self.put(function + 0x1A8, "Qf", samples, quality)
        blocks = tuple(self.reserve(0x100) for _ in counts)
        for index, (block, count, splittable, fragment) in enumerate(zip(blocks, counts, flags, previous, strict=True)):
            self.put(block + 0x98, "Q", count)
            self.put(block + 0xA4, "I", index)
            self.put(block + 0xBC, "IB", fragment, splittable)
        storage = self.reserve(8 * len(blocks)) if blocks else 0
        if blocks:
            self.put(storage, f"{len(blocks)}Q", *blocks)
        self.put(function + 0x3E0, "Q2I", storage, len(blocks), len(blocks))
        layout = function + 0x400
        ranges = [(fragment, len(tuple(rows))) for fragment, rows in groupby(previous)] or [(0, 0)]
        initial_table = self.reserve(8 * len(ranges))
        self.put(layout, "Q2IQ2I", initial_table, len(ranges), len(ranges), storage, len(blocks), len(blocks))
        offset = 0
        for index, (fragment, length) in enumerate(ranges):
            row = self.reserve(0x38)
            self.put(row, "Q3I", layout, fragment, offset, length)
            self.put(initial_table + 8 * index, "Q", row)
            offset += length
        return blocks

    def split(self, counts, flags, previous, samples, quality, sizes, alignment, threshold, *, preserve_order=True):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.sizes, self.measurements = sizes, 0
        self.put(METRICS, "4Q", 0, 0, 0, 0)
        self.put(ALIGNMENT, "I", alignment)
        self.put(THRESHOLD, "I", threshold)
        blocks = self.prepare_function(counts, flags, previous, samples, quality)
        self.call(SPLIT, ((UC_X86_REG_RCX, METRICS), (UC_X86_REG_RDX, FUNCTION), (UC_X86_REG_R8, STRATEGY)), count=160_000)
        layout = FUNCTION + 0x400
        table, count, _, order, length, _ = self.get(layout, "Q2IQ2I")
        ordered = self.get(order, f"{length}Q") if length else ()
        assert length == len(blocks) and set(ordered) == set(blocks)
        if preserve_order:
            assert ordered == blocks
        indices = {block: index for index, block in enumerate(blocks)}
        self.block_order = tuple(indices[block] for block in ordered)
        fragments = tuple(self.get(block + 0xBC, "I")[0] for block in blocks)
        group_rows = tuple(self.get(self.get(table + i * 8, "Q")[0], "Q3I") for i in range(count))
        ordinals = tuple(self.get(block + 0xA4, "I")[0] for block in ordered)
        assert ordinals == tuple(range(len(blocks))) and all(owner == layout for owner, *_ in group_rows)
        expected_groups, offset = [], 0
        for fragment, rows in groupby(fragments[index] for index in self.block_order):
            length = len(tuple(rows))
            expected_groups.append((layout, fragment, offset, length))
            offset += length
        assert group_rows == (tuple(expected_groups) or ((layout, 0, 0, 0),))
        return fragments, self.measurements, self.get(METRICS + 0x10, "2Q")


def compare(image):
    probe = ColdSplitProbe(image)
    digest = hashlib.sha256()
    totals = Counter(cases=0, admitted=0, candidates=0, retained=0, reverted=0, cold_blocks=0)
    layouts = (
        ((), (), ()), ((0,), (True,), (0,)), ((9,), (True,), (0,)),
        ((0, 40, 0, 15, 0, 0), (True,) * 6, (0,) * 6),
        ((40, 0, 0, 0), (True, True, False, True), (0,) * 4),
        ((40, 5, 1, 0, 0), (True,) * 5, (0, 0, 1, 1, 1)),
        ((40, 0, 5, 0, 0), (True,) * 5, (0, 0, 1, 1, 2)),
        ((40, UNKNOWN_COUNT, 0), (True,) * 3, (0,) * 3),
    )
    size_pairs = (((50, 0), (39, 11)), ((41, 3), (42, 2)), ((42, 2), (41, 3)), ((0, 8), (0, 8)), ((3, 0), (0, 2)))
    for (number, (counts, flags, previous)), (samples, quality), sizes, (alignment, threshold) in product(
        enumerate(layouts), ((40, 1.0), (0, 1.0), (UNKNOWN_COUNT, 1.0), (40, 0.5)), size_pairs, ((2, 0), (8, 0), (2, 10))
    ):
        admitted = cold_split_profile_eligible(samples, quality, counts)
        proposal = cold_split_fragments(counts, flags, previous) if admitted else previous
        changed = proposal != previous
        accepted = changed and cold_split_size_improves(sizes[0][0], sizes[1][0], alignment, threshold)
        final = (proposal if accepted else (0,) * len(previous)) if changed else previous
        actual = probe.split(counts, flags, previous, samples, quality, sizes, alignment, threshold)
        expected = final, int(admitted) + int(changed), sizes[1] if accepted else (0, 0)
        assert actual == expected, (number, samples, quality, sizes, alignment, threshold, actual, expected)
        totals["cases"] += 1
        totals["admitted"] += admitted
        totals["candidates"] += changed
        totals["retained"] += accepted
        totals["reverted"] += changed and not accepted
        totals["cold_blocks"] += sum(bool(fragment) for fragment in final) if accepted else 0
        digest.update(json.dumps((number, samples, quality, sizes, alignment, threshold, actual)).encode())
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
