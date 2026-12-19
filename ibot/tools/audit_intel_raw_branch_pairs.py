"""Replay raw-profile attachment for a block ending in two branches."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from ..reference.profile_records import BRANCH, U64_MAX
from .audit_intel_icp_target_vector import TAIL_CALL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_x86_shortening import map_ranges
from .audit_package_successor_profiles import NEXT_BLOCK, SuccessorProfileProbe


ATTACH_FUNCTIONS, NON_RAW, CHECK_TAIL = 0x173A40, 0x173E7C, 0x30E470
BRANCH_METHOD, SYMBOL_METHOD = 0x5610040, 0x5610060
SYMBOL = 0x5700120
EMPTY = 0xFFFFFFFFFFFFF000
RANGES = {
    "traverse_raw_profile_functions_and_check_penultimate_branch": (ATTACH_FUNCTIONS, 0x173C90),
    "probe_colliding_symbol_buckets": (0x173D5A, 0x173DA0),
    "detect_tail_call_annotation": (CHECK_TAIL, 0x30E537),
}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operands in (
        (0x173B3C, "rax, 0x21"), (0x173B4B, "r15, -0x40"),
        (0x173B60, "qword ptr [rax + 0x20]"), (0x173B79, hex(CHECK_TAIL)),
        (0x173BBB, "qword ptr [rax + 0x5d8]"),
        (0x173C68, "qword ptr [r15], rax"), (0x173C81, "qword ptr [r15 + 8], rax"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class BranchPairProbe(SuccessorProfileProbe):
    builder_table_size = 0x5E0

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(OPTIONS_GLOBAL & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for address, callback in ((BRANCH_METHOD, self.is_branch), (SYMBOL_METHOD, self.branch_symbol)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def is_branch(self, vm, address, size, data):
        assert vm.reg_read(UC_X86_REG_RDX) == self.prior_instruction
        self.classifications += 1
        vm.reg_write(UC_X86_REG_RAX, int(self.prior_branch))

    def branch_symbol(self, vm, address, size, data):
        assert vm.reg_read(UC_X86_REG_RDX) == self.prior_instruction
        self.symbol_reads += 1
        vm.reg_write(UC_X86_REG_RAX, SYMBOL)

    def seed_symbols(self, node, target, control):
        if control == "empty":
            return
        count, table = 8, self.reserve(8 * 16)
        self.put(table, "16Q", *((EMPTY, 0) * count))
        self.put(node + 0x2D0, "Q", table)
        self.put(node + 0x2E0, "I", count)
        bucket = ((SYMBOL >> 4) ^ (SYMBOL >> 9)) & 7
        if control in ("collision", "absent"):
            self.put(table + 16 * bucket, "2Q", SYMBOL + 0x1000, target)
            bucket = (bucket + 1) & 7
        if control != "absent":
            self.put(table + 16 * bucket, "2Q", SYMBOL, target)

    def pair(self, base, mode, earlier, last, target, flags, control, initial):
        destinations = (0x40, 0x50, 0x60)
        offset, trailing = (last, None) if flags == "single" else (earlier, last)
        node, engine, context, table, block, profiles, targets = self.prepare_graph(base, offset, trailing, destinations, initial)
        self.prior_branch = flags != "non_branch"
        self.classifications = self.symbol_reads = 0
        self.prior_instruction, = self.get(block, "Q")
        if trailing is not None:
            self.put(self.prior_instruction + 0x20, "I", 0x454)
        if flags == "tail_call":
            operands = self.reserve(0x30)
            self.put(operands, "B7xQB7xQB7xQ", 6, 0, 2, (6 << 56) | earlier, 2, TAIL_CALL | 1)
            self.put(self.prior_instruction + 0x10, "QI", operands, 3)
        self.put(table + 0x20, "Q", BRANCH_METHOD)
        self.put(table + 0x5D8, "Q", SYMBOL_METHOD)
        self.seed_symbols(node, targets[target], control)
        head, blocks = self.reserve(0x28), self.reserve(8)
        self.put(head, "3QH", node, node, node, 0x101)
        self.put(node, "3QH", head, head, head, 0)
        self.put(blocks, "Q", block)
        self.put(node + 0x408, "QI", blocks, 1)
        self.put(context + 0xB0, "Q", head)
        options, raw = self.reserve(0x290), self.reserve(0x38)
        self.put(OPTIONS_GLOBAL, "Q", options)
        self.put(options + 0x288, "Q", raw)
        self.put(raw + 0x30, "I", mode)
        vm = self.machine
        vm.reg_write(UC_X86_REG_RSP, self.stack_pointer)
        vm.reg_write(UC_X86_REG_RCX, engine)
        end = NEXT_BLOCK if mode else NON_RAW
        vm.emu_start(ATTACH_FUNCTIONS, end, count=20000)
        assert vm.reg_read(UC_X86_REG_RIP) == end
        return [self.get(profiles + 16 * i, "2Q") for i in range(len(destinations))]


def compare(image):
    probe = BranchPairProbe(image)
    rows = ((0x10, 0x40, 11, 5), (0x10, 0x50, 19, 7), (0x20, 0x40, 13, 6), (0x20, 0x60, 27, 1),
            (0, 0x40, U64_MAX, U64_MAX), (0, 0x50, 33, 3))
    branches = b"".join(BRANCH.pack(0, 0, *row) for row in rows)
    cases = []
    for base, mode, target, (flags, earlier), control in product(
        (0x180000000, 0x340000000), (0, 1, 2), (0x40, 0x50),
        (("branch", 0x10), ("branch", None), ("non_branch", 0x10), ("tail_call", 0x10), ("single", 0x10)),
        ("direct", "collision", "absent", "empty"),
    ):
        outgoing, _, _ = probe.attach(branches, b"", (base,), 0, base, 0x1000)
        initial = [(101, 71), (103, 73), (107, 79)]
        actual = probe.pair(base, mode, earlier, 0x20, target, flags, control, initial)
        early_probe = bool(mode and flags == "branch")
        assert probe.classifications == bool(mode and flags != "single")
        assert probe.symbol_reads == early_probe
        expected = initial.copy()
        if mode:
            for index, destination in enumerate((0x40, 0x50, 0x60)):
                extra = 0
                if early_probe and destination == target and control in ("direct", "collision"):
                    extra = outgoing.get(base + (earlier or 0), {}).get(base + destination, (0, 0))[0]
                count, miss = outgoing.get(base + 0x20, {}).get(base + destination, (0, 0))
                expected[index] = ((initial[index][0] + extra + count) & U64_MAX, miss)
        assert actual == expected
        cases.append(dict(base=base, mode=mode, target=target, flags=flags, earlier=earlier, symbol_table=control,
                          checked_branch=probe.classifications, read_symbol=probe.symbol_reads, final=actual))
    return dict(cases=len(cases), successor_slots=3 * len(cases), witnesses=cases)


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
                  fixtures=["decoded instructions, classification, and symbol lookup result",
                            "symbol-to-block map and raw native profile"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
