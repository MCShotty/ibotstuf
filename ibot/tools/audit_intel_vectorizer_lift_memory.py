"""Replay decoded x86 memory operands and canonical address nodes."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_split_exception_bridges import RANGES as HASH_RANGES
from .audit_intel_vectorizer_callee import VectorizerCalleeProbe
from .audit_intel_vectorizer_lift_exits import VectorizerLiftExitProbe
from .audit_intel_x86_shortening import MASK64, RETURN, VTABLE, map_ranges


DECODE_MEMORY, FIND_INTEGER = 0x39F590, 0x497D00
RANGES = {
    "decode_x86_memory_reference": (DECODE_MEMORY, 0x39F6EA),
    "link_base_and_index_to_current_values": (0x8284E0, 0x828780),
    "find_or_create_function_address_node": (0x829030, 0x8292D6),
    "construct_normalized_address_node": (0x830720, 0x83087D),
    "compare_address_keys": (0x824C10, 0x824D80),
}
SUPPORT = (
    (0x481DF0, 0x481DF8), (0x489810, 0x489A5B), (0x491190, 0x49126E), (0x4C15A0, 0x4C15A8), (0x4C2A70, 0x4C2C18),
    (0x825F40, 0x825FFF), (0x481C30, 0x481EB0), (0x4864E0, 0x486550), (0xAC0650, 0xAC069C), (0x59C00, 0x59C53),
    (0x342C0, 0x3432A), (0x2F30A0, 0x2F3210), (0x3BA2FC, 0x3BA304), (FIND_INTEGER, 0x497E71),
    (0x45D370, 0x45D458), HASH_RANGES["hash_exception_bridge_key"],
)


class Address(NamedTuple):
    base: str
    index: str = ""
    scale: int = 1
    displacement: int = 0
    segment: str = ""
    expression: str = ""


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x82850C, "call", "qword ptr [rax + 0x4f0]"), (0x8285E1, "mov", "qword ptr [rdi + 0xd8], rcx"),
        (0x8286D5, "mov", "qword ptr [rdi + 0xe0], rcx"), (0x8291B0, "call", "0x830720"),
        (0x82924A, "call", "0x824c10"), (0x829256, "call", "0x825f40"),
        (0x824C6B, "cmp", "rdi, qword ptr [r10]"), (0x824CE7, "cmp", "rbp, qword ptr [r10 + 0x20]"),
        (0x824D20, "cmp", "qword ptr [rcx + 0x1d0], rax"), (0x824D3F, "cmp", "qword ptr [rcx + 0x1d8], rax"),
        (0x824D4F, "cmp", "qword ptr [rcx + 0x1e0], rax"), (0x824D60, "cmp", "qword ptr [rcx + 8], rax"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(address)
    assert struct.unpack("<Q", read_rva(image, VTABLE + 0x4F0, 8))[0] == image.OPTIONAL_HEADER.ImageBase + DECODE_MEMORY
    return dict(ranges=ranges, fixtures=["decoded MOV load and store operands",
                                         "preinitialized compiler integer and pointer type caches",
                                         "runtime allocation, copy, fill, and string length",
                                         "full lift return with memory address association"])


class VectorizerLiftMemoryProbe(VectorizerLiftExitProbe):
    compiler_state_size = 0xB00
    symbolic_reference = VectorizerCalleeProbe.symbolic_reference

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(VTABLE + 0x4F0, "Q", DECODE_MEMORY)

    def allocate(self, uc, address, size, data):
        requested = uc.reg_read(UC_X86_REG_RCX)
        uc.reg_write(UC_X86_REG_RAX, self.reserve(max(1, requested)))

    def seed_constants(self, module, context, compiler_state, immediates):
        compiler, = self.get(module + 0x1D0, "Q")
        registers, = self.get(context + 0x3F0, "Q")
        self.put(registers + 0x10, "I", self.register_ids["RIP"])
        pointer_type, integer_type = self.reserve(0x18), compiler_state + 0x860
        self.put(compiler_state + 0xA38, "Q", pointer_type)
        self.put(pointer_type, "QIIQ", compiler, 0xF, 0, 0)
        self.put(integer_type + 8, "I", (64 << 8) | 0xD)
        constants = {}
        for value in sorted({*immediates, 0, 1}):
            constants[value] = self.reserve(0x28)
            self.put(constants[value], "B", 0x11)
            self.put(constants[value] + 8, "Q", integer_type)
            self.put(constants[value] + 0x18, "QI", value & MASK64, 64)
        for value, offset in enumerate((0xC0, 0xD8)):
            table = self.reserve(8 * 16)
            self.put(compiler_state + offset, "QIII", table, 1, 0, 8)
            for i in range(8):
                self.put(table + i * 16, "i", -1)
            self.put(table, "I4xQ", 64, constants[value])

        general = tuple(value for value in constants if value not in (0, 1))
        capacity = max(8, 1 << len(general).bit_length())
        table, query, found = self.reserve(capacity * 24), self.reserve(16), self.reserve(8)
        cache = compiler_state + 0xF0
        self.put(cache, "QIII", table, 0, 0, capacity)
        for i in range(capacity):
            self.put(table + i * 24, "Q", MASK64)
        for value in general:
            self.put(query, "QI", value & MASK64, 64)
            assert self.call(FIND_INTEGER, ((UC_X86_REG_RCX, cache), (UC_X86_REG_RDX, query),
                                            (UC_X86_REG_R8, found)), count=5000) == 0
            target, = self.get(found, "Q")
            self.put(target, "QI4xQ", value & MASK64, 64, constants[value])
        self.put(cache + 8, "I", len(general))
        return constants, pointer_type

    def encode(self, spec, store, width, location, expressions):
        base, index, segment = (self.register_ids[name] if name else 0 for name in (spec.base, spec.index, spec.segment))
        expr = expressions[spec.expression] if spec.expression else 0
        displacement = (SYMBOL, expr) if expr else (IMMEDIATE, spec.displacement & MASK64)
        address = ((REGISTER, base), (IMMEDIATE, spec.scale), (REGISTER, index), displacement, (REGISTER, segment))
        value = (REGISTER, self.register_ids["RAX" if width == 64 else "EAX"])
        suffix, operands = ("mr", (*address, value)) if store else ("rm", (value, *address))
        return Row(f"MOV{width}{suffix}", location, operands)

    def check_addresses(self, first, second, kinds, split, second_width, change):
        function, blocks, module, context, compiler_state = self.prepare_instructions(((), ()) if split else ((),))
        spec_pair = (first, second)
        constants, pointer_type = self.seed_constants(
            module, context, compiler_state, {value for spec in spec_pair for value in (spec.scale, spec.displacement)}
        )
        symbol = self.reserve(0x30)
        expressions = {name: self.symbolic_reference(symbol, 4 if name != "shifted" else -4)
                       for name in sorted({spec.expression for spec in spec_pair} - {""})}
        start = self.encode(first, kinds[0], 64, 0x100, expressions)
        end = self.encode(second, kinds[1], second_width, 0x120, expressions)
        middle = (self.row("MOV64rr", 0x110, change, "RCX"),) if change else ()
        bodies = ((start,), (*middle, end)) if split else ((start, *middle, end),)
        for block, body in zip(blocks, bodies, strict=True):
            self.write_block_code(block, body, 0)
        abstract = self.run_native_lift(function, module, context, end=RETURN)
        mapping = self.read_tree(self.get(abstract, "Q")[0])
        nodes = tuple(node for block in blocks for node in self.read_vector(mapping[block] + 0x10))
        assert len(nodes) == 2 + bool(change)
        seed = self.read_vector(mapping[blocks[0]] + 0x28)
        keys, address_nodes = [], []
        for position, (spec, node, store) in enumerate(zip(spec_pair, (nodes[0], nodes[-1]), kinds, strict=True)):
            base, index, segment = (self.register_ids[name] if name else 0 for name in (spec.base, spec.index, spec.segment))
            expr = expressions.get(spec.expression, 0)
            assert self.get(node + 0x88, "I4xQI4xqI4xQB") == (base, spec.scale, index, spec.displacement,
                                                            segment, expr, 1)
            assert self.get(node + 0x82, "3B") == (store, not store, 1)
            expected = tuple((nodes[1] if position and name == change else seed[self.roots[register]]) if register else 0
                             for name, register in ((spec.base, base), (spec.index, index)))
            assert self.get(node + 0xD8, "2Q") == expected
            operand_registers = self.read_vector(node + 0x1B8)
            operand_slots = self.operand_slots(node)
            assert self.get(node + 0x160, "Q") == (len(operand_registers),)
            assert len(operand_registers) <= len(operand_slots)
            assert all(self.get(slot, "Q") == (0,) for slot in operand_slots[len(operand_registers):])
            operand_slots = operand_slots[:len(operand_registers)]
            suffix = MASK64 - 1 if expr else MASK64
            numeric_slots = [slot for slot, reg in zip(operand_slots, operand_registers, strict=True) if reg == MASK64]
            assert tuple(self.get(slot, "Q")[0] for slot in numeric_slots) == (
                (constants[spec.scale],) if expr else (constants[spec.scale], constants[spec.displacement])
            )
            if expr:
                expression_slot = operand_slots[operand_registers.index(suffix)]
                value, = self.get(expression_slot, "Q")
                assert self.get(value + 0x148, "B") == (1,) and self.get(value + 0x150, "Q") == (expr,)
            key = (*expected, spec.scale, spec.displacement, expr)
            keys.append(key)
            address_node, = self.get(node + 0x180, "Q")
            address_nodes.append(address_node)
            assert self.get(address_node + 8, "Q") == (pointer_type,)
            assert self.get(address_node + 0x188, "B") == (1,)
            assert self.get(address_node + 0x1D0, "QqQ") == (spec.scale, spec.displacement, expr)
            assert tuple(self.get(slot, "Q")[0] for slot in self.operand_slots(address_node)) == expected
            if position == 0 or keys[0] != key:
                assert self.get(address_node + 0x1E8, "B") == (store,)
                assert self.get(address_node + 0x1F0, "Q") == (node,)
                assert self.get(address_node + 0x1F8, "Q") == self.get(node + 8, "Q")
        reused = keys[0] == keys[1]
        assert (address_nodes[0] == address_nodes[1]) == reused
        assert self.get(abstract + 0x118, "Q") == (len(set(keys)),)
        assert self.get(abstract + 0x128, "Q") == (len(set(zip(keys, kinds, strict=True))),)
        return dict(cases=1, memory_instructions=2, reused_addresses=reused, distinct_addresses=not reused,
                    symbolic_operands=sum(bool(spec.expression) for spec in spec_pair)), dict(
            reused=reused, base_definition_names=[self.read_string(key[0] + 0x40) if key[0] else None for key in keys],
            access_kinds=["store" if store else "load" for store in kinds]
        )


def compare(probe):
    totals, witnesses = Counter(), {}
    address = Address("RBX", "R8")
    rip = Address("RIP", expression="original")
    profiles = (
        ("same", address, address, 64, ""), ("scale", address, address._replace(scale=4), 64, ""),
        ("displacement", address, address._replace(displacement=-16), 64, ""),
        ("base_definition", address, address, 64, "RBX"), ("index_definition", address, address, 64, "R8"),
        ("width", address, address, 32, ""), ("alias", address, Address("EBX", "R8D"), 64, ""),
        ("segment", address, address._replace(segment="FS"), 64, ""),
        ("without_index", address._replace(index=""), address._replace(index=""), 64, ""),
        ("same_symbol", rip, rip, 64, ""), ("distinct_expression", rip, rip._replace(expression="copy"), 64, ""),
        ("symbol_addend", rip, rip._replace(expression="shifted"), 64, ""),
    )
    for (name, first, second, width, change), split, first_store, second_store in product(
        profiles, (False, True), (False, True), (False, True),
    ):
        result, witness = probe.check_addresses(first, second, (first_store, second_store), split, width, change)
        totals.update(result)
        if split and not first_store and second_store:
            witnesses[name] = witness
    return dict(totals=dict(totals), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLiftMemoryProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
