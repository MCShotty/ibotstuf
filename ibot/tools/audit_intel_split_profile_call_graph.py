"""Replay Intel's call indexing for the profile2 splitter."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_splitting import index_profile_split_calls, profile_split_layout_eligible
from .audit_intel_false_dep_callee_admission import LOCK, UNLOCK
from .audit_intel_icp_aggressive_index import RAX
from .audit_intel_icp_block_materialization import RANGES as CLASSIFIER_RANGES
from .audit_intel_icp_callee_liveness import FIND_SYMBOL, RANGES as SYMBOL_RANGES, TARGET_SLOT
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL, IndexVectorProbe
from .audit_intel_icp_target_vector import TAIL_CALL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_profile_callers import ENUMERATE, QUALITY_ONE, write_function_list
from .audit_intel_split_profile_measurement import STRATEGY, put_profile_split_cache
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, OPCODE_COUNT, VTABLE, map_ranges


BUILD_CALL_INDEX = 0x37CA90
CONTEXT = STRATEGY + 0x200
RANGES = {
    "index_profile_split_calls": (BUILD_CALL_INDEX, 0x37D1FA),
    "resize_call_index": (0x37BFD0, 0x37C0A0),
    "grow_call_index": (0x380670, 0x380885),
    **{name: CLASSIFIER_RANGES[name] for name in ("is_call_or_tail_call", "is_native_call", "has_tail_call_annotation")},
    **{name: SYMBOL_RANGES[name] for name in ("read_plain_symbol_reference", "find_function_for_symbol")},
}
METHODS = ((VTABLE, 0xE0, 0x39A130), (ANALYSIS_VTABLE, 0x38, 0x2DB6B0), (VTABLE, TARGET_SLOT, FIND_SYMBOL))


class CallBlock(NamedTuple):
    count: int
    instructions: tuple[tuple[str, int], ...]


class FunctionCalls(NamedTuple):
    blocks: tuple[CallBlock, ...]
    ordinal: int = 0
    samples: int = 80
    quality: float = 1.0
    laid_out: bool = True


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x37CB39], 1) == QUALITY_ONE
    for table, slot, method in METHODS:
        target, = struct.unpack("<Q", read_rva(image, table + slot, 8))
        assert target == image.OPTIONAL_HEADER.ImageBase + method
    for site, mnemonic, operands in (
        (0x37CAB9, "call", "0x37bfd0"), (0x37CAD1, "call", "0x37bfd0"),
        (0x37CBD7, "je", "0x37d138"), (0x37CC02, "call", "qword ptr [rax + 0xe0]"),
        (0x37CC24, "call", "qword ptr [rax + 0x5d8]"), (0x37CC3D, "call", "0x2ffc00"),
        (0x37CC4B, "cmp", "dword ptr [rax + 0x418], 0"), (0x37CC6A, "mov", "r12, qword ptr [rax]"),
        (0x37CEDF, "mov", "qword ptr [rax + rcx*8], r13"), (0x37D114, "mov", "qword ptr [rax + rcx*8], r12"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, builder_methods=METHODS,
                synthetic_inputs=["enumerated functions and decoded x86 instructions", "symbol-to-function associations",
                                  "baseline block orders", "runtime synchronization, allocation and byte copy"])


class ProfileCallIndexProbe(IndexVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (ENUMERATE, ENUMERATE + 1), (LOCK, UNLOCK + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((QUALITY_ONE, QUALITY_ONE + 4),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(STRATEGY, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(STRATEGY + 8, "Q", CONTEXT)
        self.put(CONTEXT + 0x3E8, "Q", BUILDER)
        self.opcodes = {self.opcode_name(i): i for i in range(OPCODE_COUNT)}
        for table, slot, method in METHODS:
            self.put(table + slot, "Q", method)
        for address, callback in ((ENUMERATE, self.enumerate_functions), (LOCK, self.lock), (UNLOCK, self.unlock)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def enumerate_functions(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == CONTEXT
        self.enumerations += 1
        output = uc.reg_read(UC_X86_REG_RDX)
        write_function_list(self, output, self.function_list)
        uc.reg_write(UC_X86_REG_RAX, output)

    def lock(self, uc, address, size, data):
        assert not self.locked and uc.reg_read(UC_X86_REG_RCX) == CONTEXT + 0x328
        self.locked = True
        self.lookups += 1

    def unlock(self, uc, address, size, data):
        assert self.locked and uc.reg_read(UC_X86_REG_RCX) == CONTEXT + 0x328
        self.locked = False

    def make_symbols(self, functions, associations):
        sentinel, bucket = self.reserve(0x20), self.reserve(0x10)
        symbols = tuple(self.reserve(0x20) for _ in associations)
        nodes = tuple(self.reserve(0x20) for function in associations if function is not None)
        self.put(CONTEXT + 0x2F0, "Q", sentinel)
        self.put(CONTEXT + 0x300, "Q", bucket)
        self.put(CONTEXT + 0x318, "Q", 0)
        self.put(bucket, "2Q", nodes[-1] if nodes else sentinel, nodes[0] if nodes else sentinel)
        linked = tuple((symbol, functions[fn]) for symbol, fn in zip(symbols, associations, strict=True) if fn is not None)
        for node, following, (symbol, function) in zip(nodes, (*nodes[1:], sentinel) if nodes else (), linked, strict=True):
            self.put(node + 8, "3Q", following, symbol, function)
        return symbols

    def prepare_instructions(self, block, instructions, symbols):
        code = self.reserve(32 * len(instructions)) if instructions else 0
        for i, (kind, symbol) in enumerate(instructions):
            if kind == "indirect":
                opcode = "CALL64r"
                operands = ((REGISTER, RAX),)
            elif kind == "return":
                opcode = "RET64"
                operands = ()
            else:
                expression = self.reserve(0x18)
                self.put(expression, "B3xIQQ", 2, int(kind == "variant"), 0, symbols[symbol])
                opcode = "JMP_1" if kind in ("tail", "jump") else "CALL64pcrel32"
                operands = ((SYMBOL, expression),)
                if kind == "tail":
                    operands += ((MARKER, 0), (IMMEDIATE, TAIL_CALL))
            storage = self.reserve(16 * len(operands)) if operands else 0
            self.put_instruction(code + 32 * i, storage, self.opcodes[opcode], 0, 0, operands)
        self.put(block, "3Q", code, code + 32 * len(instructions), code + 32 * len(instructions))

    def read_index(self, offset, blocks, block_count):
        start, end, limit = self.get(STRATEGY + offset, "3Q")
        assert end - start == 16 * block_count and end <= limit
        rows = []
        for row in range(start, end, 16):
            storage, count, capacity = self.get(row, "Q2I")
            assert count <= capacity
            assert storage in self.allocations if count else storage == row + 16 and capacity == 0
            rows.append(tuple(blocks[pointer] for pointer in self.get(storage, f"{count}Q")))
        return tuple(rows)

    def build_index(self, functions, scan_order, associations, orders):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.locked, self.lookups, self.enumerations = False, 0, 0
        self.put(STRATEGY + 0x68, "6Q", 0, 0, 0, 0, 0, 0)
        self.put(STRATEGY + 0x10, "Q", len(orders))
        addresses = tuple(self.reserve(0x500) for _ in functions)
        self.function_list = tuple(addresses[index] for index in scan_order)
        symbols = self.make_symbols(addresses, associations)
        blocks = {}
        for index, (address, function) in enumerate(zip(addresses, functions, strict=True)):
            self.put(address + 0x290, "I", function.ordinal)
            self.put(address + 0x1A8, "Qf", function.samples, function.quality)
            count = len(function.blocks)
            pointers = self.reserve(8 * count) if count else 0
            self.put(address + 0x3E0, "Q2I", pointers, count, count)
            self.put(address + 0x418, "I", count if function.laid_out else 0)
            for i, (samples, instructions) in enumerate(function.blocks):
                block = self.reserve(0x100)
                blocks[index, i] = block
                self.put(pointers + 8 * i, "Q", block)
                self.put(block + 0x98, "Q", samples)
                self.prepare_instructions(block, instructions, symbols)
        put_profile_split_cache(self, STRATEGY + 0x20, tuple(blocks[key] for key in orders), orders.values())
        self.call(BUILD_CALL_INDEX, ((UC_X86_REG_RCX, STRATEGY),), count=450_000)
        assert not self.locked and self.enumerations == 1
        inverted = {pointer: index for index, pointer in blocks.items()}
        return tuple(self.read_index(offset, inverted, len(orders)) for offset in (0x68, 0x80))


def compare(image):
    probe = ProfileCallIndexProbe(image)
    associations = (0, 1, 2, None, 3, 4, 1, 5)
    counters = Counter(cases=0, indexed_calls=0, duplicate_calls=0, tail_calls=0, unresolved_symbols=0,
                       callees_without_layout=0, callees_without_order=0, callers_without_order=0,
                       unsampled_blocks=0, rejected_functions=0)
    digest = hashlib.sha256()
    for direction, counts, (ordinal, samples, quality), repetitions, include_missing, empty in product(
        (False, True), ((0, UNKNOWN_COUNT), (1, 7), (UNKNOWN_COUNT - 1, 1)),
        ((0, 80, 1.0), (0xFFFFFFFF, 80, 1.0), (0, UNKNOWN_COUNT, 1.0), (0, 80, 0.65), (0, 0, 1.0)),
        (1, 5), (False, True), (False, True),
    ):
        functions = (
            FunctionCalls((CallBlock(63, (("call", 1), ("tail", 2), ("call", 6), ("indirect", 0), ("return", 0)) * repetitions
                                     + (("call", 3), ("call", 4), ("call", 5), ("call", 7), ("variant", 0), ("jump", 1))),
                           CallBlock(counts[0], (("call", 1), ("tail", 0))), CallBlock(80, ()))),
            FunctionCalls((CallBlock(counts[1], (("call", 0), ("call", 2), ("tail", 6))),), ordinal, samples, quality),
            FunctionCalls((CallBlock(17, (("call", 1), ("tail", 1))), CallBlock(9, (("call", 2),)))),
            FunctionCalls((CallBlock(0, ()),), laid_out=False),
            FunctionCalls((CallBlock(0, ()),)),
            FunctionCalls(()),
        )
        scan_order = tuple(range(len(functions))) if not empty else ()
        active = tuple((fn, block) for fn in (0, 1, 2, 4) for block in range(len(functions[fn].blocks))
                       if include_missing or (fn != 4 and (fn, block) != (0, 1)))
        if direction:
            scan_order, active = scan_order[::-1], active[::-1]
        orders = {block: order for order, block in enumerate(active)}
        inputs, lookups = [], 0
        for fn in scan_order:
            function = functions[fn]
            if not profile_split_layout_eligible(function.ordinal, function.samples, function.quality, len(function.blocks)):
                counters["rejected_functions"] += 1
                continue
            for i, (count, instructions) in enumerate(function.blocks):
                if count in (0, UNKNOWN_COUNT):
                    counters["unsampled_blocks"] += 1
                    continue
                targets = []
                for kind, symbol in instructions:
                    if kind not in ("call", "tail"):
                        continue
                    lookups += 1
                    callee = associations[symbol]
                    if callee is None:
                        counters["unresolved_symbols"] += 1
                    elif not functions[callee].laid_out or not functions[callee].blocks:
                        counters["callees_without_layout"] += 1
                    else:
                        entry = (callee, 0)
                        if entry in orders:
                            counters["tail_calls"] += kind == "tail"
                        else:
                            counters["callees_without_order"] += 1
                        targets.append(entry)
                inputs.append(((fn, i), count, targets))
                if (fn, i) not in orders and any(target in orders for target in targets):
                    counters["callers_without_order"] += 1
        expected = index_profile_split_calls(orders, len(orders), inputs)
        actual = probe.build_index(functions, scan_order, associations, orders)
        assert actual == expected and probe.lookups == lookups, (scan_order, orders, actual, expected, probe.lookups, lookups)
        counters["cases"] += 1
        counters["indexed_calls"] += sum(map(len, actual[0]))
        counters["duplicate_calls"] += sum(len(targets) - len(set(targets)) for targets in actual[1])
        digest.update(json.dumps((direction, counts, ordinal, samples, quality, repetitions, include_missing, empty, actual)).encode())
    return dict(**counters, result_sha256=digest.hexdigest())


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
