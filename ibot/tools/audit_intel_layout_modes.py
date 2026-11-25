"""Verify the default layout modes and the workers' strategy selection."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RDI,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


BLOCK_MODE, FUNCTION_MODE = 0x22056C8, 0x220A598
SPLIT_ENABLED, SPLIT_STRATEGY, SMALL_THRESHOLD, BRANCH_CLUSTERS = 0x220A1E0, 0x2209AF8, 0x2205C18, 0x2204B70
QUALITY_ONE, FUNCTION_DISPATCH = 0x1753EF8, 0x384740
CHOOSE_BLOCK_LAYOUT, BLOCK_STRATEGY_DISPATCH, BLOCK_STRATEGY_READY = 0x330390, 0x330597, 0x3306BD
BLOCK_SKIP, BLOCK_MODE_ONE, BLOCK_SMALL, BLOCK_GENERAL = 0x330730, 0x330698, 0x330414, 0x33043D
SPLIT_CHECK, SPLIT_SKIP, SPLIT_MISSING_PROFILE, SPLIT_ACCEPT = 0x37B754, 0x37BC8F, 0x37BCA0, 0x37B7A3
ALLOCATE = 0x3BA2AC
DEFAULT_SMALL_THRESHOLD, DEFAULT_BLOCK_MODE, DEFAULT_FUNCTION_MODE = 10, 6, 2
BLOCK_TABLES = {1: 0x1B6E320, 2: 0x1B6E2E0, 3: 0x1B6E2F0, 4: 0x1B6E300, 5: 0x1B6E330,
                6: 0x1B6E310, 7: 0x1B6E330}
SMALL_TSP_TABLE = 0x1B6E2D0
RANGES = {
    "block_reorder_initializer_tail": (0x20E009, 0x20E131),
    "function_reorder_initializer_tail": (0x213F09, 0x214031),
    "copy_cli_option_initial_value": (0x3321DD, 0x332238),
    "register_ext_tsp": (0x20DD00, 0x20DE75),
    "register_hfsort": (0x213BE4, 0x213CED),
    "deprecated_cache_plus_replacement": (0x32F70F, 0x32F768),
    "deprecated_hfsort_plus_replacement": (0x381290, 0x3812D6),
    "default_tsp_threshold": (0x20E8AB, 0x20E918),
    "default_min_branch_clusters": (0x20C6A8, 0x20C724),
    "block_reorder_entry_gate": (0x3307E8, 0x33080A),
    "pass_mode_to_block_worker": (0x331E64, 0x331E84),
    "block_reorder_selection": (CHOOSE_BLOCK_LAYOUT, 0x330759),
    "function_reorder_mode_read": (0x3824E0, 0x382517),
    "function_reorder_selection": (0x3825B5, 0x3825FB),
    "function_hfsort_call": (0x382721, 0x38274F),
    "default_split_functions": (0x213148, 0x21321F),
    "split_functions_check": (SPLIT_CHECK, 0x37B7A5),
}
SCRATCH = 0x5600000
STACK, INPUT, OWNER, ALLOCATION = (SCRATCH + offset for offset in (0x3000, 0x4000, 0x5000, 0x6000))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    sites = (
        (0x20E06A, 0, BLOCK_MODE), (0x213F6A, 0, FUNCTION_MODE),
        (0x20E009, 1, BLOCK_MODE - 0x80), (0x213F09, 1, FUNCTION_MODE - 0x80),
        (0x20E8EB, 0, SMALL_THRESHOLD), (0x20C6A8, 0, BRANCH_CLUSTERS), (0x2131F8, 0, SPLIT_ENABLED),
        (0x32F761, 0, BLOCK_MODE), (0x3812CF, 0, FUNCTION_MODE),
        (0x3307F0, 0, BLOCK_MODE), (0x331E64, 1, BRANCH_CLUSTERS), (0x331E6F, 1, BLOCK_MODE),
        (0x3824E0, 1, FUNCTION_MODE), (0x37B754, 0, SPLIT_ENABLED),
        (0x3303F3, 1, QUALITY_ONE), (0x330406, 1, SMALL_THRESHOLD),
    )
    for address, operand, expected in sites:
        assert rip_target(instructions[address], operand) == expected, hex(address)
    for address, value in (
        (0x20E052, DEFAULT_BLOCK_MODE), (0x213F52, DEFAULT_FUNCTION_MODE),
        (0x20DE6E, DEFAULT_BLOCK_MODE), (0x213BE4, DEFAULT_FUNCTION_MODE),
        (0x20E8EB, DEFAULT_SMALL_THRESHOLD), (0x2131F8, 1), (0x20C6A8, 0), (0x32F761, 6), (0x3812CF, 4),
    ):
        assert instructions[address].operands[1].imm == value
    for address, mnemonic, operands in (
        (0x3321DD, "mov", "r14, r9"), (0x33221C, "mov", "rcx, qword ptr [r14]"),
        (0x332222, "mov", "byte ptr [rdi + 0x80], al"),
        (0x20E12C, "call", "0x332190"), (0x21402C, "call", "0x332190"),
        (0x213CE6, "mov", "dword ptr [rbp - 0x48], ebx"),
        (0x3306CB, "call", "qword ptr [rax]"), (0x331E7F, "call", "0x330390"),
        (0x38272D, "call", "0x865550"),
    ):
        instruction = instructions[address]
        assert (instruction.mnemonic, instruction.op_str) == (mnemonic, operands), hex(address)
    labels = {
        "block_mode": (0x20E0C2, "reorder-blocks"), "function_mode": (0x213FC2, "reorder-functions"),
        "threshold": (0x20E8AB, "tsp-threshold"), "branch_clusters": (0x20C718, "min-branch-clusters"),
        "split": (0x2131B8, "split-functions"), "block_algorithm": (0x20DD00, "ext-tsp"),
        "function_algorithm": (0x213C42, "hfsort"),
    }
    for address, name in labels.values():
        assert image.get_string_at_rva(rip_target(instructions[address], 1)) == name.encode(), name
    methods = {table: struct.unpack("<Q", read_rva(image, table, 8))[0] - image.OPTIONAL_HEADER.ImageBase
               for table in (*dict.fromkeys(BLOCK_TABLES.values()), SMALL_TSP_TABLE)}
    assert methods[BLOCK_TABLES[DEFAULT_BLOCK_MODE]] == 0x816460 and methods[SMALL_TSP_TABLE] == 0x8147E0
    function_entries = struct.unpack("<8I", read_rva(image, FUNCTION_DISPATCH, 32))
    assert function_entries[DEFAULT_FUNCTION_MODE] == 0x382721 and function_entries[3] == 0
    assert struct.unpack("<f", read_rva(image, QUALITY_ONE, 4)) == (1.0,)
    return dict(ranges=ranges, default_block_mode=6, default_function_mode=2, default_tsp_threshold=10,
                default_split_enabled=True, default_min_branch_clusters=False,
                block_method_rvas=methods, function_dispatch=function_entries)


class LayoutModeProbe:
    def __init__(self, image):
        self.machine = Uc(UC_ARCH_X86, UC_MODE_64)
        dispatch = read_rva(image, FUNCTION_DISPATCH, 32)
        destinations = tuple((entry, entry + 1) for (entry,) in struct.iter_unpack("<I", dispatch) if entry)
        map_ranges(self.machine, image, (*RANGES.values(), (FUNCTION_DISPATCH, FUNCTION_DISPATCH + 32), *destinations),
                   UC_PROT_READ | UC_PROT_EXEC)
        map_ranges(self.machine, image, ((QUALITY_ONE, QUALITY_ONE + 4),), UC_PROT_READ)
        self.machine.mem_map(SCRATCH, 0x8000, UC_PROT_READ | UC_PROT_WRITE)
        for page in {address & -0x1000 for address in (SMALL_THRESHOLD, SPLIT_ENABLED, SPLIT_STRATEGY)}:
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(ALLOCATE & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_write(ALLOCATE, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.allocate, begin=ALLOCATE, end=ALLOCATE)
        for stop in (BLOCK_SKIP, BLOCK_MODE_ONE, BLOCK_SMALL, BLOCK_GENERAL, SPLIT_SKIP, SPLIT_MISSING_PROFILE,
                     SPLIT_ACCEPT):
            self.machine.hook_add(UC_HOOK_CODE, self.checkpoint, begin=stop, end=stop)
        self.stop_at_admission = True

    def put(self, address, fmt, *value):
        self.machine.mem_write(address, struct.pack("<" + fmt, *value))

    def allocate(self, uc, address, size, data):
        self.machine.mem_write(ALLOCATION, bytes(0x30))
        uc.reg_write(UC_X86_REG_RAX, ALLOCATION)

    def checkpoint(self, uc, address, size, data):
        if self.stop_at_admission:
            uc.emu_stop()

    def run(self, start, *, end=0, count=128, **registers):
        self.machine.reg_write(UC_X86_REG_RSP, STACK)
        register_ids = dict(rax=UC_X86_REG_RAX, rdx=UC_X86_REG_RDX, r8=UC_X86_REG_R8, rbp=UC_X86_REG_RBP,
                            rdi=UC_X86_REG_RDI, r12=UC_X86_REG_R12)
        for name, value in registers.items():
            self.machine.reg_write(register_ids[name], value)
        self.machine.emu_start(start, end, count=count)
        return self.machine.reg_read(UC_X86_REG_RIP)

    def choose_block_route(self, mode, blocks, samples, quality, threshold):
        self.put(SMALL_THRESHOLD, "I", threshold)
        self.put(INPUT + 0x3E8, "I", blocks)
        self.put(INPUT + 0x1A8, "Qf", samples, quality)
        return self.run(CHOOSE_BLOCK_LAYOUT, rdx=INPUT, r8=mode)

    def construct_block_strategy(self, mode, entry):
        self.stop_at_admission = False
        result = self.run(entry, end=BLOCK_STRATEGY_READY, rbp=mode, r12=0, rdi=0)
        self.stop_at_admission = True
        assert result == BLOCK_STRATEGY_READY and self.machine.reg_read(UC_X86_REG_RBX) == ALLOCATION
        return struct.unpack("<Q", self.machine.mem_read(ALLOCATION, 8))[0]

    def choose_split_route(self, enable, checked, nonempty, filtered, strategy):
        self.put(SPLIT_ENABLED, "B", enable)
        self.put(SPLIT_STRATEGY, "B", strategy)
        self.put(INPUT + 0x420, "B3xB", checked, filtered)
        self.put(INPUT + 0x598, "2Q", OWNER, OWNER + (8 if nonempty else 0))
        return self.run(SPLIT_CHECK, rdx=OWNER, r8=INPUT)


def compare(image, metadata):
    probe = LayoutModeProbe(image)
    block_cases = split_cases = 0
    for mode, blocks, count, quality, threshold in product(
        range(8), (0, 1, 10, 11), (0, 200, (1 << 64) - 1), (0.0, 0.5, 1.0, float("nan")), (0, 10),
    ):
        if not mode or not blocks:
            expected = BLOCK_SKIP
        elif mode == 1:
            expected = BLOCK_MODE_ONE
        elif count == (1 << 64) - 1 or quality != 1.0:
            expected = BLOCK_SKIP
        elif blocks <= threshold and mode != 7:
            expected = BLOCK_SMALL
        else:
            expected = BLOCK_GENERAL
        assert probe.choose_block_route(mode, blocks, count, quality, threshold) == expected
        block_cases += 1
    for mode, table in BLOCK_TABLES.items():
        entry = BLOCK_MODE_ONE if mode == 1 else BLOCK_STRATEGY_DISPATCH
        assert probe.construct_block_strategy(mode, entry) == table
    assert probe.construct_block_strategy(DEFAULT_BLOCK_MODE, BLOCK_SMALL) == SMALL_TSP_TABLE

    for mode, entry in enumerate(metadata["function_dispatch"]):
        if entry:
            assert probe.run(0x3825B5, count=13, rax=mode, rbp=STACK + 0x180) == entry
    for enabled, checked, nonempty, filtered, strategy in product(range(2), range(2), range(2), range(2), range(3)):
        if not enabled:
            expected = SPLIT_SKIP
        elif checked and not nonempty:
            expected = SPLIT_MISSING_PROFILE
        else:
            expected = SPLIT_SKIP if filtered and strategy != 1 else SPLIT_ACCEPT
        assert probe.choose_split_route(enabled, checked, nonempty, filtered, strategy) == expected
        split_cases += 1
    return dict(block_admission_cases=block_cases, block_strategy_cases=8, function_strategy_cases=7,
                split_admission_cases=split_cases)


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
    result = observe(args.dll, image)
    args.out.write_text(json.dumps(dict(sha256=digest, **result, comparison=compare(image, result)), indent=2) + "\n")


if __name__ == "__main__":
    main()
