"""Replay incoming call distances used to score Intel's profile-guided split."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from typing import NamedTuple

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_splitting import profile_caller_distance
from .audit_intel_icp_block_materialization import RANGES as MAP_RANGES
from .audit_intel_icp_index_vector import IndexVectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_profile_cut import CALLERS, CALL_WEIGHT
from .audit_intel_split_profile_measurement import put_profile_split_cache
from .audit_intel_x86_shortening import map_ranges


ENUMERATE, QUALITY_ONE = 0x2FFF40, 0x1753EF8
ARENA = 0x57E0000
STRATEGY, CONTEXT, RESULT = ARENA, ARENA + 0x200, ARENA + 0x800
RANGES = {
    "collect_incoming_calls_for_cut": (CALLERS, 0x37E3C1),
    "lookup_profile_split_cache": MAP_RANGES["lookup_block_symbol"],
}


class FunctionProfile(NamedTuple):
    order: int
    entry_address: int
    incoming: tuple[int, ...]
    ordinal: int = 0
    samples: int = 80
    quality: float = 1.0
    block_count: int = 1
    entry_count: int = 80


class CallerBlock(NamedTuple):
    owner: int
    order: int
    address: int
    length: int
    count: int


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x37D7D2], 1) == CALL_WEIGHT
    assert rip_target(instructions[0x37D87F], 1) == QUALITY_ONE
    assert read_rva(image, QUALITY_ONE, 4) == b"\0\0\x80\x3f"
    for site, mnemonic, operands in (
        (0x37D85D, "call", "0x2fff40"), (0x37D893, "cmp", "dword ptr [rax + 0x290], -1"),
        (0x37D8A0, "cmp", "qword ptr [rax + 0x1a8], -1"), (0x37D993, "cmp", "rax, qword ptr [r15 + 0x68]"),
        (0x37DBB9, "cmp", "rax, rsi"), (0x37DBBE, "cmp", "rsi, rbp"),
        (0x37DE46, "add", "rsi, qword ptr [rbx + 8]"), (0x37E1DF, "cmova", "r15, rax"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, synthetic_inputs=["binary context function list and block profile fields",
                "incoming call lists and cached orders, addresses and lengths", "runtime allocation and byte copy"])


def write_function_list(probe, output, functions):
    size = 8 * len(functions)
    begin = probe.reserve(size) if size else 0
    if begin:
        probe.put(begin, f"{len(functions)}Q", *functions)
    probe.put(output, "3Q", begin, begin + size, begin + size)


class IncomingCallProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((QUALITY_ONE, QUALITY_ONE + 4), (ENUMERATE, ENUMERATE + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(CALL_WEIGHT & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(ENUMERATE, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.enumerate_functions, begin=ENUMERATE, end=ENUMERATE)
        self.put(STRATEGY + 8, "Q", CONTEXT)

    def enumerate_functions(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == CONTEXT
        self.enumerations += 1
        output = uc.reg_read(UC_X86_REG_RDX)
        write_function_list(self, output, self.function_list)
        uc.reg_write(UC_X86_REG_RAX, output)

    def collect(self, functions, callers, function_order, weight):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.enumerations = 0
        self.put(CALL_WEIGHT, "d", weight)
        entries = tuple(self.reserve(0x100) for _ in functions)
        addresses = tuple(self.reserve(0x500) for _ in functions)
        blocks = tuple(self.reserve(0x100) for _ in callers)
        self.function_list = tuple(addresses[i] for i in function_order)
        incoming = self.reserve(16 * (1 + max(fn.order for fn in functions)))
        self.put(STRATEGY + 0x68, "Q", incoming)
        for address, entry, fn in zip(addresses, entries, functions, strict=True):
            self.put(address + 0x290, "I", fn.ordinal)
            self.put(address + 0x1A8, "Qf", fn.samples, fn.quality)
            vector = self.reserve(8)
            self.put(vector, "Q", entry)
            self.put(address + 0x3E0, "QI", vector, fn.block_count)
            self.put(entry + 0x68, "Q", address)
            self.put(entry + 0x98, "Q", fn.entry_count)
            if fn.incoming:
                size = len(fn.incoming)
                callers_at = self.reserve(8 * size)
                self.put(callers_at, f"{size}Q", *(blocks[i] for i in fn.incoming))
                self.put(incoming + 16 * fn.order, "Q2I", callers_at, size, size)
        for block, caller in zip(blocks, callers, strict=True):
            self.put(block + 0x68, "Q", addresses[caller.owner])
            self.put(block + 0x98, "Q", caller.count)
        put_profile_split_cache(self, STRATEGY + 0x20, (*entries, *blocks),
                                (*(fn.order for fn in functions), *(block.order for block in callers)))
        put_profile_split_cache(self, STRATEGY + 0x38, blocks, (block.length for block in callers))
        put_profile_split_cache(self, STRATEGY + 0x50, (*entries, *blocks),
                                (*(fn.entry_address for fn in functions), *(block.address for block in callers)))
        result = self.call(CALLERS, ((UC_X86_REG_RCX, STRATEGY), (UC_X86_REG_RDX, RESULT),
                                    (UC_X86_REG_R8, addresses[0])), count=230_000)
        assert result == RESULT and self.enumerations == int(bool(weight))
        begin, end, _ = self.get(RESULT, "3Q")
        return tuple(self.get(row, "2Q") for row in range(begin, end, 16))


def compare(image):
    probe = IncomingCallProbe(image)
    gates = ({}, {"ordinal": 0xFFFFFFFF}, {"samples": UNKNOWN_COUNT}, {"quality": 0.5}, {"block_count": 0},
             {"entry_count": 0}, {"entry_count": UNKNOWN_COUNT})
    totals = Counter(cases=0, selected_calls=0, zero_counts=0, target_entry_calls=0, profile_rejections=0,
                     same_function_calls=0, wide_distances=0, duplicate_rows=0, disabled_weight=0)
    digest = hashlib.sha256()
    for target_order, (gate_index, gate), reverse, wide, weight in product(
        (0, 4, 6, 9, 17), enumerate(gates), (False, True), (False, True), (0.0, 0.95),
    ):
        large = 0x500000000 if wide else 0
        functions = (
            FunctionProfile(target_order, 1000, (1, 4, 5)),
            FunctionProfile(1, 360, (1, 4, 1, 6)),
            FunctionProfile(7, large + 2827, (0, 3, 6, 2), **gate),
            FunctionProfile(10, large + 4576, (3, 4)),
            FunctionProfile(13, 6120, (2, 6)),
        )
        callers = (
            CallerBlock(1, 2, 473, 10, 12), CallerBlock(2, 8, large + 3014, 5, 0),
            CallerBlock(0, 5, 1078, 4, 80), CallerBlock(3, 4, 4402, 9, 1),
            CallerBlock(3, 12, 4850, 2, UNKNOWN_COUNT), CallerBlock(4, 3, large + 7000, 0, 60),
            CallerBlock(4, 11, 6190, 18, 20),
        )
        order = tuple(range(len(functions)))
        if reverse:
            order = order[::-1]
        expected = []
        if weight:
            for function in (functions[i] for i in order):
                if (function.ordinal == 0xFFFFFFFF or function.samples == UNKNOWN_COUNT or function.quality != 1.0
                        or not function.block_count or function.entry_count in (0, UNKNOWN_COUNT)):
                    totals["profile_rejections"] += 1
                    continue
                for index in function.incoming:
                    caller = callers[index]
                    if caller.owner == 0:
                        totals["same_function_calls"] += 1
                        continue
                    end = (caller.address + caller.length) & UNKNOWN_COUNT
                    pair = profile_caller_distance(target_order, caller.order, function.order, end,
                                                   function.entry_address, caller.count)
                    if pair is not None:
                        expected.append(pair)
                        totals["target_entry_calls"] += function is functions[0]
        actual = probe.collect(functions, callers, order, weight)
        assert actual == tuple(expected), (target_order, gate_index, reverse, wide, weight, actual, expected)
        totals["cases"] += 1
        totals["selected_calls"] += len(actual)
        totals["zero_counts"] += sum(count == 0 for _, count in actual)
        totals["wide_distances"] += sum(distance > 0xFFFFFFFF for distance, _ in actual)
        totals["duplicate_rows"] += len(actual) - len(set(actual))
        totals["disabled_weight"] += not weight
        digest.update(json.dumps((target_order, gate_index, reverse, wide, weight, actual)).encode())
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
