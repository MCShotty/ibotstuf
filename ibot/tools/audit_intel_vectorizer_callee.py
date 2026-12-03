"""Replay the forward vectorizer's original callee and constant-load gate."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_index_handoff import HASH_DATA, HASH_NAME, RANGES as HASH_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_pic_classification import RIP
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_vectorizer_candidates import CHECK_CALLEE, VectorizerCandidateProbe
from .audit_intel_x86_shortening import BUILDER, MASK64, MC_INFO, VTABLE, map_ranges


CONSTANTS = 0x22075B0
RANGES = {
    "validate_callee_and_collect_constant_loads": (CHECK_CALLEE, 0x33F8D0),
    "has_instruction_pointer_base": (0x3A2F10, 0x3A2F4D),
    "decode_x86_memory_reference": (0x39F590, 0x39F6EA),
    "resolve_symbol_and_addend": (0x39A240, 0x39A2C2),
}
METHODS = ((0x740, 0x3A2F10), (0x4F0, 0x39F590), (0x5F0, 0x39A240))
TRACE_DATA = {"a": 0x102000, "b": 0xFFFFFFFFFFFFFFF8}
DEFAULT_VALUES = (90, 123, 55)
CALL_OPCODES = ("CALL64r", "CALL64pcrel32", "tail")


class Load(NamedTuple):
    name: str
    offset: int
    rip_based: bool = True


class Body(NamedTuple):
    rows: tuple[str | Load, ...]
    successors: tuple[int, ...]


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x33F4AD, "call", "qword ptr [rax + 0xe0]"), (0x33F4C5, "call", "0x30e470"),
        (0x33F54E, "cmp", "rax, 8"), (0x33F570, "cmp", "qword ptr [rax], rdx"),
        (0x33F60C, "bt", "rax, 0x14"), (0x33F617, "bt", "rax, 0x13"),
        (0x33F62F, "call", "qword ptr [rax + 0x740]"), (0x33F6D4, "call", "0x32eae0"),
        (0x33F721, "add", "rax, r15"), (0x33F833, "test", "byte ptr [rax + 0x10], 0x20"),
        (0x33F886, "cmp", "rax, 0x80"), (0x3A2F38, "cmp", "dword ptr [rsp + 0x20], ecx"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    assert rip_target(instructions[0x33F506], 1) == CONSTANTS
    for slot, target in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + target
    return dict(ranges=ranges, global_constant_vector=CONSTANTS,
                fixtures=["decoded callee CFGs and supplied abstract block groups", "named source data objects",
                          "runtime memory and symbol-map storage"])


class VectorizerCalleeProbe(VectorizerCandidateProbe):
    def __init__(self, image):
        super().__init__(image)
        code = (*RANGES.values(), (0x292330, 0x2923CA),
                *(HASH_RANGES[name] for name in ("hash_string", "hash_bytes", "find_string_bucket", "compare_string_bytes")))
        map_ranges(self.machine, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (HASH_DATA,), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(CONSTANTS & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for slot, target in METHODS:
            self.put(VTABLE + slot, "Q", target)

    def check_callee(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.state
        assert uc.reg_read(UC_X86_REG_RDX) in self.functions

    def prepare_abstract(self, uc, address, size, data):
        function = uc.reg_read(UC_X86_REG_R8)
        output = uc.reg_read(UC_X86_REG_RDX)
        assert uc.reg_read(UC_X86_REG_RCX) == self.state
        assert self.get(output, "3Q") == (0, 0, 0)
        self.abstract_calls.append(function)
        groups = self.region_groups.get(function, ())
        if groups:
            storage = self.reserve(24 * len(groups))
            self.put(output, "3Q", storage, storage + 24 * len(groups), storage + 24 * len(groups))
            for i, blocks in enumerate(groups):
                if blocks:
                    nodes = self.reserve(8 * len(blocks))
                    self.put(nodes, f"{len(blocks)}Q", *blocks)
                    self.put(storage + i * 24, "3Q", nodes, nodes + 8 * len(blocks), nodes + 8 * len(blocks))

    def put_data_symbols(self, data_addresses=TRACE_DATA):
        capacity = 8
        buckets = self.reserve(12 * (capacity + 1))
        self.put(self.context + 0x2C0, "QIIII", buckets, capacity, len(data_addresses), 0, 0x10)
        symbols = {}
        for text, start in data_addresses.items():
            symbol, name, entry, data = (self.reserve(size) for size in (0x30, 0x30, 0x30, 0x38))
            raw = text.encode("ascii")
            symbols[text] = symbol + 8
            self.put(symbol, "Q", name)
            self.put(symbol + 16, "B", 1)
            self.put(name, "Q", len(raw))
            self.machine.mem_write(name + 0x18, raw + b"\0")
            self.put(data + 0x30, "Q", start)
            self.put(entry, "QQ", name + 0x18, len(raw))
            digest = self.call(HASH_NAME, ((UC_X86_REG_RCX, entry),), count=5000)
            self.put(entry, "QQ", len(raw), data)
            self.machine.mem_write(entry + 0x10, raw + b"\0")
            slot = digest & (capacity - 1)
            for step in range(1, capacity):
                if self.get(buckets + slot * 8, "Q") == (0,):
                    break
                slot = (slot + step) & (capacity - 1)
            self.put(buckets + slot * 8, "Q", entry)
            self.put(buckets + 8 * (capacity + 1) + 4 * slot, "I", digest)
        return symbols

    def symbolic_reference(self, symbol, offset):
        expression = self.reserve(0x20)
        self.put(expression, "B3xIQQ", 2, 0, 0, symbol)
        if offset:
            constant, compound = self.reserve(0x18), self.reserve(0x20)
            self.put(constant, "B15xQ", 1, offset & MASK64)
            self.put(compound, "B3xIQQQ", 0, 0, 0, expression, constant)
            return compound
        return expression

    def write_callee(self, function, bodies, regions, symbols):
        blocks = tuple(self.reserve(0xD0) for _ in bodies)
        owned = self.reserve(max(8, 8 * len(blocks)))
        self.put(function + 0xA0, "Q", self.context)
        self.put(function + 0x3E0, "QII", owned, len(blocks), len(blocks))
        self.put(owned, f"{len(blocks)}Q", *blocks)
        self.region_groups[function] = tuple(tuple(blocks[i] for i in region) for region in regions)
        for i, (block, (code, successors)) in enumerate(zip(blocks, bodies, strict=True)):
            outgoing = self.reserve(max(8, 8 * len(successors)))
            predecessors = tuple(blocks[j] for j, row in enumerate(bodies) for target in row.successors if target == i)
            incoming = self.reserve(max(8, 8 * len(predecessors)))
            self.put(block + 0x18, "QII", incoming, len(predecessors), len(predecessors))
            self.put(block + 0x28, "QII", outgoing, len(successors), len(successors))
            self.put(incoming, f"{len(predecessors)}Q", *predecessors)
            self.put(outgoing, f"{len(successors)}Q", *(blocks[j] for j in successors))
            rows = []
            for j, op in enumerate(code):
                operands = ()
                if isinstance(op, Load):
                    expression = self.symbolic_reference(symbols[op.name], op.offset)
                    base = RIP if op.rip_based else 0x3D
                    operands = ((REGISTER, 0x33), (REGISTER, base), (IMMEDIATE, 1),
                                (REGISTER, 0), (SYMBOL, expression), (REGISTER, 0))
                    opcode = "MOV64rm"
                elif op == "MOV64mr":
                    operands = ((REGISTER, 0x3D), (IMMEDIATE, 1), (REGISTER, 0),
                                (IMMEDIATE, 16), (REGISTER, 0), (REGISTER, 0x33))
                    opcode = op
                elif op in ("tail", "CALL64pcrel32"):
                    operands = ((SYMBOL, self.symbolic_reference(symbols["a"], 0)),)
                    opcode = "CALL64pcrel32"
                    if op == "tail":
                        operands = (*operands, (MARKER, 0), (IMMEDIATE, (4 << 56) | 1))
                        opcode = "JMP_4"
                elif op == "CALL64r":
                    opcode, operands = op, ((REGISTER, 0x33),)
                else:
                    opcode = op
                rows.append(Row(opcode, 0x2000 + 0x100 * i + j, operands))
            self.write_block_code(block, rows, 0)
        return blocks

    def replay_callee(self, bodies, regions, capacity):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.region_groups, self.abstract_calls = {}, []
        self.state, self.context, function = (self.reserve(n) for n in (0x30, 0x480, 0x500))
        self.functions = (function,)
        symbols = self.prepare_memory_metadata()
        self.write_callee(function, bodies, regions, symbols)
        storage = self.seed_constants(capacity)
        previous = self.allocations.copy()
        verdict = self.call(CHECK_CALLEE, ((UC_X86_REG_RCX, self.state), (UC_X86_REG_RDX, function)), count=300_000) & 255
        start, end, limit = self.get(CONSTANTS, "3Q")
        assert start <= end <= limit and verdict in (0, 1)
        if storage != start:
            if storage:
                del previous[storage]
            previous[start] = limit - start
        assert previous == self.allocations
        return bool(verdict), self.constant_addresses(), len(self.abstract_calls)

    def prepare_memory_metadata(self):
        register_info = self.reserve(0x60)
        self.put(BUILDER + 0x60, "Q", register_info)
        self.put(register_info + 0x10, "I", RIP)
        self.put(self.context + 0x3C8, "Q", MC_INFO)
        self.put(self.context + 0x3E8, "Q", BUILDER)
        return self.put_data_symbols()

    def seed_constants(self, capacity):
        storage = self.reserve(8 * capacity) if capacity else 0
        used = min(capacity, len(DEFAULT_VALUES))
        if storage:
            self.put(storage, f"{used}Q", *DEFAULT_VALUES[:used])
        self.put(CONSTANTS, "3Q", storage, storage + 8 * used, storage + 8 * capacity)
        return storage

    def constant_addresses(self):
        start, end, limit = self.get(CONSTANTS, "3Q")
        assert start <= end <= limit
        return self.get(start, f"{(end - start) // 8}Q") if start else ()


def expected_callee(bodies, regions, capacity):
    if any(op in CALL_OPCODES for body in bodies for op in body.rows):
        return False, DEFAULT_VALUES[:capacity], 0
    for region in regions:
        if len(region) != 1 or region[0] in bodies[region[0]].successors:
            return False, (), 1
    constants = []
    for rows, successors in bodies:
        for op in rows:
            if op == "MOV64mr" or isinstance(op, Load) and not op.rip_based:
                return False, tuple(constants), 1
            if isinstance(op, Load):
                constants.append((TRACE_DATA[op.name] + op.offset) & MASK64)
        if not successors and "RET64" not in rows:
            return False, tuple(constants), 1
    return len(constants) == 16, tuple(constants), 1


def cases():
    for count, split in product((0, 1, 15, 16, 17, 23), (False, True)):
        loads = tuple(Load("a" if i % 2 else "b", (i // 3 - 2) * 8) for i in range(count))
        bodies = ((Body(loads[:count // 2], (1,)), Body((*loads[count // 2:], "RET64"), ())) if split
                  else (Body((*loads, "RET64"), ()),))
        yield "load_count", bodies, ()
        yield "single_block_abstract_group", bodies, ((0,),)
        if split:
            yield "multi_block_abstract_group", bodies, ((0, 1),)
    loads = (Load("a", 0),) * 16
    for position, op in product((0, 8, 16), (*CALL_OPCODES, "MOV64mr", Load("a", 8, False), "NOOP")):
        rows = (*loads[:position], op, *loads[position:], "RET64")
        yield "instruction_gate", (Body(rows, ()),), ()
    yield "cycle_without_abstract_group", (Body(loads, (0,)),), ()
    yield "cycle_with_abstract_group", (Body(loads, (0,)),), ((0,),)
    yield "exit_without_return", (Body(loads, ()),), ()
    yield "empty_exit", (Body(loads, (1,)), Body((), ())), ()
    yield "two_exits", (Body(loads, (1, 2)), Body(("RET64",), ()), Body(("RET64",), ())), ()
    yield "one_of_two_exits_without_return", (Body(loads, (1, 2)), Body(("RET64",), ()), Body(("NOOP",), ())), ()
    yield "empty_abstract_group", (Body((*loads, "RET64"), ()),), ((),)


def compare(probe):
    totals, examples = Counter(), []
    for (name, bodies, regions), capacity in product(cases(), (0, 4, 16, 32)):
        actual = probe.replay_callee(bodies, regions, capacity)
        assert actual == expected_callee(bodies, regions, capacity), (name, bodies, regions, capacity, actual)
        accepted, constants, abstract_calls = actual
        totals.update(cases=1, accepted=accepted, reached_analysis=abstract_calls, retained_addresses=len(constants))
        if capacity == 4 and name in ("exit_without_return", "cycle_with_abstract_group", "cycle_without_abstract_group"):
            examples.append(dict(case=name, accepted=accepted, constant_count=len(constants)))
    return dict(totals=dict(totals), examples=examples)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerCalleeProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
