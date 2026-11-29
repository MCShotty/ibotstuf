"""Replay Intel's validation and initialization of normalized CFG counts."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RIP, UC_X86_REG_RSP

from ..reference.profile_records import U64_MAX
from .audit_intel_alternate_profile_edges import AlternateEdgeProbe
from .audit_intel_application_presets import HEAP
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import RETURN, map_ranges


ENTRY, NEXT_STAGE = 0x578180, 0x5782BF
ENTRY_FLOOR, ONE = 0x2218CD0, 0x1753EF8
RANGES = {
    "validate_profile_and_accumulate_predecessor_counts": (ENTRY, NEXT_STAGE),
    "reset_cfg_counts_for_invalid_profile": (0x578A72, 0x578AE3),
    "identify_primary_and_additional_entry_blocks": (0x2C5210, 0x2C529B),
}
EDGES = (
    ((1, 23, 5), (2, 9, 2), (3, 11, U64_MAX)),
    ((0, 19, 1), (2, 0, 0), (3, U64_MAX, 3), (4, U64_MAX - 3, 7)),
    ((1, 35, 4), (3, 9, 2), (3, 5, 1)),
    ((4, 37, 3), (4, 101, 6)),
    ((4, 93, 6), (1, 17, 8)),
)


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert read_rva(image, ONE, 4) == b"\x00\x00\x80\x3f"
    assert rip_target(code[0x5781AC], 1) == ONE
    assert rip_target(code[0x5781CC], 0) == ENTRY_FLOOR
    for site, operands in (
        (0x57819A, "rax, -1"), (0x5781BF, "byte ptr [rcx + 0x1c0], 1"),
        (0x5781F2, "qword ptr [rcx + 0x1a8], 1"), (0x578226, hex(0x2C5210)),
        (0x578248, "qword ptr [rbx + 0x98], r12"), (0x578299, hex(0x5782A2)),
        (0x57829B, "qword ptr [rdx + 0x98], r9"), (0x578AA7, "qword ptr [rax + 0x98], r10"),
        (0x578AC0, "qword ptr [rcx], r10"), (0x578AC3, "qword ptr [rcx + 8], r10"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class CountInitializationProbe(AlternateEdgeProbe):
    def __init__(self, image, stop_site=NEXT_STAGE):
        super().__init__(image)
        self.stop_site = stop_site
        map_ranges(self.machine, image, (*RANGES.values(), (stop_site, stop_site + 1)), UC_PROT_READ | UC_PROT_EXEC,
                   reuse_pages=True)
        map_ranges(self.machine, image, ((ONE, ONE + 4),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ENTRY_FLOOR & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.finish_hook = self.machine.hook_add(UC_HOOK_CODE, self.finish, begin=stop_site, end=stop_site)

    def finish(self, vm, address, size, data):
        vm.emu_stop()

    def initialize(self, count, quality, flags, floor, extra_entry, priors, edges):
        self.heap, self.allocations = HEAP, {}
        function = self.reserve(0x3F0)
        blocks = [self.reserve(0xC0) for _ in priors]
        layout = self.reserve(8 * len(blocks))
        self.put(layout, f"{len(blocks)}Q", *blocks)
        self.put(function + 0x1A8, "QI12xB", count, quality, flags)
        self.put(function + 0x3E0, "QI", layout, len(blocks))
        label = 0x5700410
        self.put(blocks[3] + 0x70, "Q", label)
        if extra_entry:
            keys, mask = self.reserve(8 * 16), 7
            self.put(keys, "16Q", *((0xFFFFFFFFFFFFF000, 0) * 8))
            self.put(function + 0xE0, "Q8xI", keys, 8)
            bucket = ((label >> 4) ^ (label >> 9)) & mask
            self.put(keys + 16 * bucket, "2Q", label + 0x1000, 41)
            self.put(keys + 16 * ((bucket + 1) & mask), "2Q", label, 73)
        self.put(blocks[2] + 0x50, "I", 1)
        self.put(blocks[4] + 0xB0, "B", 1)
        positions = []
        for block, prior, successors in zip(blocks, priors, edges, strict=True):
            self.put(block + 0x68, "Q", function)
            self.put(block + 0x98, "Q", prior)
            edge_words = tuple((count, miss) for _, count, miss in successors)
            position = self.seed_edges(block, tuple(blocks[destination] for destination, _, _ in successors), edge_words)
            positions.append(position)
        reached = self.run(function, floor)
        return (reached, self.get(function + 0x1A8, "Q")[0],
                [self.get(block + 0x98, "Q")[0] for block in blocks],
                [[self.get(position + 16 * index, "2Q") for index in range(len(successors))]
                 for position, successors in zip(positions, edges, strict=True)])

    def run(self, function, floor=False):
        self.put(ENTRY_FLOOR, "B", int(floor))
        self.put(self.stack_pointer, "Q", RETURN)
        vm = self.machine
        vm.reg_write(UC_X86_REG_RCX, function)
        vm.reg_write(UC_X86_REG_RSP, self.stack_pointer)
        vm.emu_start(ENTRY, RETURN, count=15000)
        stop = vm.reg_read(UC_X86_REG_RIP)
        assert stop in (RETURN, self.stop_site)
        return stop == self.stop_site


def compare(image):
    probe = CountInitializationProbe(image)
    profiles = ((17, 91, 101, 53, 44), (U64_MAX, 0, U64_MAX, U64_MAX, U64_MAX),
                (1, U64_MAX, 0, U64_MAX - 3, 7))
    witnesses, digest = [], hashlib.sha256()
    cases = slots = 0
    for count, quality, flags, floor, extra, priors, edges in product(
        (0, 27, U64_MAX), (0x3F800000, 0x3F000000, 0x7FC00000), (0, 1, 2, 3),
        (False, True), (False, True), profiles, (EDGES, ((),) * 5),
    ):
        actual = probe.initialize(count, quality, flags, floor, extra, priors, edges)
        initialized = False
        want_count, want_blocks = count, list(priors)
        want_edges = [[(count, miss) for _, count, miss in successors] for successors in edges]
        if count == U64_MAX or quality != 0x3F800000:
            want_blocks = [0] * len(priors)
            want_edges = [[(0, 0)] * len(successors) for successors in edges]
        elif flags & 1:
            initialized = True
            if floor and count == 0:
                want_count = 1
            preserved = (0, 2, 3, 4) if extra else (0, 2, 4)
            want_blocks = [prior if index in preserved and prior != U64_MAX else 0 for index, prior in enumerate(priors)]
            for successors in edges:
                for target, edge_count, _ in successors:
                    if target != 0 and edge_count != U64_MAX:
                        want_blocks[target] = (want_blocks[target] + edge_count) & U64_MAX
        expected = (initialized, want_count, want_blocks, want_edges)
        assert actual == expected, (count, quality, flags, floor, extra, priors, edges, actual, expected)
        cases += 1
        slots += sum(map(len, edges))
        digest.update(json.dumps(actual).encode("ascii"))
        if count == 0 and flags in (0, 1) and edges == EDGES and priors == profiles[0]:
            witnesses.append(dict(quality_bits=quality, flags=flags, zero_count_floor=floor, extra_entry=extra, result=actual))
    return dict(cases=cases, block_counts=5 * cases, edge_slots=slots, output_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(dll_sha256=digest, ranges=observe(args.dll, image), comparison=compare(image),
                  fixtures=["decoded CFG, additional entry symbols, prior Count and Miss", "profile quality and option values"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
