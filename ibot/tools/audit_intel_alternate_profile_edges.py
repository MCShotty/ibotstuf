"""Replay Intel's alternate profile count transfer into the decoded CFG."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R13, UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RIP, UC_X86_REG_RSP

from ..reference.profile_records import U64_MAX
from .audit_intel_application_presets import ApplicationPresetProbe, HEAP
from .audit_intel_icp_jump_cfg import LOOKUP_EDGE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


ATTACH, NEXT = 0x17504B, 0x174920
FIND_BLOCK = (0x29BCA0, 0x29BD0D)
RANGES = {
    "match_profile_edge_to_cfg_successor": (ATTACH, 0x1751E1),
    "find_block_containing_original_offset": FIND_BLOCK,
    "find_first_successor_slot": LOOKUP_EDGE,
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x175057, "qword ptr [rcx + 8], r13"), (0x175069, "rsi, rax"),
        (0x175096, hex(FIND_BLOCK[0])), (0x1750A7, hex(FIND_BLOCK[0])),
        (0x1750BE, "rdi, rax"), (0x1750C3, "rbx, r14"),
        (0x1751D4, hex(LOOKUP_EDGE[0])), (0x1751D9, "qword ptr [rax], rsi"),
        (0x29BCD1, "r10, qword ptr [r9 + rax*8]"), (0x29BD05, "rax, rdx"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class AlternateEdgeProbe(ApplicationPresetProbe):
    def __init__(self, image):
        super().__init__(image, ())
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def seed_blocks(self, base, extents):
        function = self.reserve(0x430)
        self.put(function + 0x60, "2Q", base, max((end for _, end in extents), default=0))
        blocks = {start: self.reserve(0x90) for start, end in extents}
        if blocks:
            table = self.reserve(16 * len(blocks))
            self.put(function + 0x420, "QI", table, len(blocks))
            for index, (start, end) in enumerate(extents):
                self.put(blocks[start] + 0x80, "2I", start, end)
                self.put(table + 16 * index, "2Q", start, blocks[start])
        return function, blocks

    def seed_edges(self, block, destinations, initial):
        if not destinations:
            return 0
        pointers, profiles = self.reserve(8 * len(destinations)), self.reserve(16 * len(destinations))
        self.put(pointers, f"{len(destinations)}Q", *destinations)
        self.put(block + 0x28, "QI4xQI", pointers, len(destinations), profiles, len(destinations))
        for index, (count, miss) in enumerate(initial):
            self.put(profiles + 16 * index, "2Q", count, miss)
        return profiles

    def attach(self, base, extents, owner, destinations, source, target, count, initial):
        self.heap, self.allocations = HEAP, {}
        function, blocks = self.seed_blocks(base, extents)
        targets = tuple(blocks[key] for key in destinations)
        profiles = self.seed_edges(blocks[owner], targets, initial) if blocks else 0
        decoded_src, decoded_dst = self.reserve(0x1A0), self.reserve(0x1A0)
        self.put(decoded_src + 0x198, "Q", base + source)
        self.put(decoded_dst + 0x198, "Q", base + target)
        source_slot, edge, decoy, edges, row = (self.reserve(size) for size in (8, 0x20, 0x20, 0x10, 0x20))
        self.put(source_slot, "Q", decoded_src)
        self.put(edge + 8, "Q8xQ", decoded_dst, count)
        self.put(decoy + 8, "Q8xQ", decoded_src, 31337)
        self.put(edges, "2Q", decoy, edge)
        self.put(row + 0x18, "Q", edges)
        vm = self.machine
        stack = self.stack_pointer & -16
        frame = stack + 0x80
        self.put(frame - 0x50, "Q", function)
        self.put(frame + 0x80, "Q", source_slot)
        for reg, value in ((UC_X86_REG_RSP, stack), (UC_X86_REG_RBP, frame), (UC_X86_REG_R13, decoded_dst),
                           (UC_X86_REG_R15, 0), (UC_X86_REG_RAX, row)):
            vm.reg_write(reg, value)
        vm.emu_start(ATTACH, NEXT, count=10000)
        assert vm.reg_read(UC_X86_REG_RIP) == NEXT
        return [self.get(profiles + 16 * index, "2Q") for index in range(len(destinations))]


def compare(image):
    probe = AlternateEdgeProbe(image)
    extents = ((0, 0x10), (0x20, 0x30), (0x30, 0x40), (0x50, 0x60))
    routes = (
        ("different_blocks", 0x02, 0x27, 0x20), ("exact_block_start", 0, 0x30, 0x30),
        ("source_at_end", 0x10, 0x27, None), ("target_at_end", 0x02, 0x40, None),
        ("source_below_function", -1, 0x20, None), ("target_below_function", 0, -1, None),
        ("target_at_function_end", 0x01, 0x60, None), ("target_beyond_function", 0, 0x65, None),
        ("equal_address_self_edge", 0x06, 0x06, 0), ("different_addresses_in_one_block", 0x06, 0x07, None),
        ("source_in_gap", 0x18, 0x27, None), ("no_successor_at_target", 0x03, 0x52, 0x50),
    )
    successors = ((), (0x20,), (0x20, 0x20, 0), (0x30,) * 6 + (0x20,),
                  (0x30,) * 7 + (0x20,), (0x30,) * 8 + (0x20,), (0x30,) * 16 + (0x20,))
    counts = (0, 23, (1 << 63) - 1, 1 << 63, U64_MAX)
    digest = hashlib.sha256()
    runs = updated = slots = 0
    witnesses = {}
    for base, (route, source, target, matches), destinations, count in product(
        (0x140000000, 0x4F0000000), routes, successors, counts,
    ):
        initial = [(U64_MAX - 9, 101 + index) for index in range(len(destinations))]
        actual = probe.attach(base, extents, 0, destinations, source, target, count, initial)
        expected = initial.copy()
        if matches in destinations and 0 < count < 1 << 63:
            index = destinations.index(matches)
            expected[index] = ((initial[index][0] + count) & U64_MAX, initial[index][1])
            updated += 1
        assert actual == expected, (route, destinations, count, actual, expected)
        runs += 1
        slots += len(actual)
        digest.update(json.dumps((base, route, destinations, count, actual)).encode("ascii"))
        if count == 23 and len(destinations) in (3, 9):
            witnesses[route, len(destinations)] = actual
    assert probe.attach(0x140000000, (), 0, (), 0, 0, 23, []) == []
    return dict(cases=runs + 1, successor_slots=slots, changed_edges=updated, output_sha256=digest.hexdigest(),
                witnesses=[dict(route=route, slots=size, final=result) for (route, size), result in witnesses.items()])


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
                  fixtures=["prepared alternate profile records", "decoded CFG blocks and successor counters"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
