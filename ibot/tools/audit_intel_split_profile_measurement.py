"""Replay the profile-guided split trial through Intel's x86 assembler."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.function_splitting import fragment_emission_offsets, measure_function_fragments, rebase_profile_trial
from .audit_intel_icp_block_materialization import RANGES as MAP_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_split_fragment_emission import ALIGN_BLOCKS
from .audit_intel_split_pipeline import CONTEXT, FUNCTION, SplitMeasurementProbe
from .audit_intel_x86_shortening import map_ranges


TRIAL = 0x37D220
ARENA = 0x57D0000
STRATEGY, RESULT = ARENA, ARENA + 0x100
WARM_NAME_DATA = (0x1F25268, 0x1F25272)
RANGES = {
    "measure_and_rebase_cache_directed_trial": (TRIAL, 0x37D785),
    "lookup_cached_address": MAP_RANGES["lookup_block_symbol"],
    "select_warm_section_name": (0x3005F8, 0x300654),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert read_rva(image, WARM_NAME_DATA[0], 10) == b".text.warm"
    for site, mnemonic, operands in (
        (0x37D26A, "cmp", "dword ptr [rcx + 0xbc], 1"), (0x37D2B3, "call", "0x2c3420"),
        (0x37D2C7, "call", "0x300160"), (0x37D347, "sub", "ecx, dword ptr [rbp + 0x78]"),
        (0x37D34A, "mov", "dword ptr [rbp + 0x78], r13d"), (0x37D36B, "mov", "r13, qword ptr [r13 + 0x18]"),
        (0x37D746, "add", "rsi, qword ptr [rbx + 8]"), (0x30064F, "jmp", "0x30074a"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, native_pipeline="split-pipeline.json",
                synthetic_inputs=["decoded x86 blocks and their original address and size caches",
                                  "estimated warm region base", "assembler context and section factories",
                                  "runtime allocation and copying"])


def put_profile_split_cache(probe, pointer, blocks, values):
    capacity = 32
    while len(blocks) >= 3 * capacity // 4:
        capacity *= 2
    empty = (0xFFFFFFFFFFFFF000, 0)
    buckets = [empty] * capacity
    for block, value in zip(blocks, values, strict=True):
        index = ((block ^ (block >> 5)) >> 4) & (capacity - 1)
        step = 1
        while buckets[index] != empty:
            index = (index + step) & (capacity - 1)
            step += 1
        buckets[index] = block, value
    storage = probe.reserve(16 * capacity)
    probe.put(storage, f"{2 * capacity}Q", *(word for bucket in buckets for word in bucket))
    probe.put(pointer, "Q3I", storage, len(blocks), 0, capacity)


class ProfileTrialProbe(SplitMeasurementProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (WARM_NAME_DATA,), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(STRATEGY + 8, "Q", CONTEXT)
        self.put(CONTEXT + 0x425, "B", 1)

    def get_cold_section(self, uc, address, size, data):
        name, length = self.get(uc.reg_read(UC_X86_REG_RDX), "2Q")
        section = bytes(uc.mem_read(name, length)).decode("ascii")
        assert section in (".text.cold", ".text.warm")
        self.section_names.append(section)
        uc.reg_write(UC_X86_REG_RAX, self.new_section())

    def prepare_trial_layout(self, decoded, counts, previous, warm_start, align):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.measurements, self.section_names = 0, []
        self.rows = decoded
        self.put(ALIGN_BLOCKS, "B", align)
        self.put(STRATEGY + 0x18, "Q", warm_start)
        blocks = self.prepare_function(counts, (True,) * len(decoded), previous, 80, 1.0)
        for block in blocks:
            self.put(block + 0x68, "Q", FUNCTION)
        return blocks

    def trial(self, decoded, previous, original, cut, warm_start, align):
        blocks = self.prepare_trial_layout(decoded, (80,) * len(decoded), previous, warm_start, align)
        put_profile_split_cache(self, STRATEGY + 0x38, blocks, (length for _, length in original))
        put_profile_split_cache(self, STRATEGY + 0x50, blocks, (start for start, _ in original))
        vector = self.reserve(0x10)
        storage, count = self.get(FUNCTION + 0x410, "QI")
        self.put(vector, "Q2I", storage, count, count)
        self.call(TRIAL, ((UC_X86_REG_RCX, STRATEGY), (UC_X86_REG_RDX, RESULT),
                          (UC_X86_REG_R8, vector), (UC_X86_REG_R9, cut)), count=180_000)
        assert self.measurements == 1 and len(self.emitted) == 1
        return self.get(RESULT, "2Q"), tuple(self.get(block + 0x78, "2I") for block in blocks)


def expected_trial(previous, sizes, cut, align):
    first_cold = next((index for index, fragment in enumerate(previous) if fragment == 1), len(previous))
    proposed = tuple(0 if index <= cut else 2 for index in range(first_cold)) + tuple(previous[first_cold:])
    groups = [[] for _ in range(max(proposed) + 1)]
    fragment = 0
    for label, size in zip(proposed, sizes, strict=True):
        fragment = max(fragment, label)
        groups[fragment].append(size)
    labels = []
    for group in groups:
        end, positions = fragment_emission_offsets(group, align=align)
        labels.append((0, end, positions))
    hot, cold, ranges = measure_function_fragments(labels)
    return proposed, (hot, cold), tuple(block for group in ranges for block in group), tuple(map(len, groups))


def compare(image):
    probe = ProfileTrialProbe(image)
    rax = REGISTER, probe.registers["RAX"]
    instructions = {
        "r": ("RET64", (), 1), "n": ("NOOP", (), 1),
        "w": ("MOV64ri", (rax, (IMMEDIATE, 0x102030405060708)), 10),
        "a": ("ADD64ri8", (rax, rax, (IMMEDIATE, 3)), 4),
    }
    fixtures = (
        ((0, 0, 0), ((0, 0, "r"), (0, 0, "nr"), (0, 0, "wr"))),
        ((0, 0, 0, 0), ((8, 0, "r"), (4, 3, "ar"), (8, 4, "r"), (16, 0, "nwr"))),
        ((0, 0, 0, 1, 1), ((1, 0, "wr"), (8, 5, "r"), (8, 0, "r"), (1, 0, "ar"), (1, 0, "r"))),
        ((0, 0, 1, 1), ((8, 4, "w"), (16, 0, "nr"), (16, 8, "nawr"), (4, 0, "r"))),
        ((0, 1, 1), ((1, 0, "r"), (4, 0, "wr"), (16, 0, "ar"))),
    )
    totals = Counter(cases=0, emitted_block_ranges=0, hot_ranges=0, warm_ranges=0, cold_ranges=0,
                     empty_cold_sections=0, cold_blocks_emitted_in_warm_section=0, wide_address_cases=0)
    digest = hashlib.sha256()
    for (number, (previous, rows)), origin, warm_start, align in product(
        enumerate(fixtures), (0x100, 0xFFFFFFFD, 0x500000000), (0x800, 0xFFFFFFFA, 0x600000000), (False, True),
    ):
        boundary = next((i for i, fragment in enumerate(previous) if fragment == 1), len(previous))
        original = tuple((origin + index * 0x20, 2 + (index * 5) % 11) for index in range(len(previous)))
        decoded = tuple((alignment, limit, 0, tuple(instructions[opcode][:2] for opcode in sequence))
                        for alignment, limit, sequence in rows)
        sizes = tuple((sum(instructions[opcode][2] for opcode in sequence), alignment, limit)
                      for alignment, limit, sequence in rows)
        for cut in range(boundary):
            fragments, counts, ranges, group_sizes = expected_trial(previous, sizes, cut, align)
            expected = rebase_profile_trial(fragments, ranges, original, cut, warm_start)
            actual = probe.trial(decoded, previous, original, cut, warm_start, align)
            assert probe.emitted == [(fragments, counts, ranges)] and actual == expected, (
                number, cut, origin, warm_start, align, probe.emitted, fragments, counts, ranges, expected, actual,
            )
            expected_names = [".text.cold", ".text.warm"][:len(group_sizes) - 1]
            assert probe.section_names == expected_names
            totals["cases"] += 1
            totals["emitted_block_ranges"] += len(previous)
            totals["hot_ranges"] += cut + 1
            totals["warm_ranges"] += boundary - cut - 1
            totals["cold_ranges"] += len(previous) - boundary
            totals["empty_cold_sections"] += len(group_sizes) > 1 and group_sizes[1] == 0
            totals["cold_blocks_emitted_in_warm_section"] += (len(previous) - boundary) if max(fragments) == 2 else 0
            totals["wide_address_cases"] += origin >= 0xFFFFFFFD or warm_start >= 0xFFFFFFFA
            digest.update(json.dumps((number, cut, origin, warm_start, align, actual, probe.emitted,
                                     probe.section_names, group_sizes)).encode())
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
