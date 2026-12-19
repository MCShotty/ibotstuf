"""Replay Intel's conditional move, address, and spill-restore emitters."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.mispredict import (
    AddressComputation, CONDITIONAL_MOVE_OPCODES, MemoryAddress, conditional_move_instruction, conversion_frame_size,
    lower_predicated_address, lower_predicated_register_move, lower_unconditional_spill,
)
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_builders import RSP as CALL_STACK
from .audit_intel_icp_index_vector import HEAP, IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_mispredict_legality import REGION
from .audit_intel_mispredict_lower_list import LOWER_SPILL, OUTPUT, LowerListProbe
from .audit_intel_mispredict_memory_gep import GEP_VTABLE, REMAP, TOP
from .audit_intel_mispredict_region_entry import OWNER, node
from .audit_intel_mispredict_simple_moves import MOVE_VTABLE
from .audit_intel_mispredict_spills import SPILL_RECORD
from .audit_intel_mispredict_stack_frame import CPU_LEVEL, STACK_REG
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, VTABLE, map_ranges


MOVE, ADDRESS, CMOV = 0x11605E0, 0x1160750, 0x3A28B0
COND, INVERSE, REGISTER_MOVE, LEA = 0x39D4D0, 0x39DE90, 0x3AB0B0, 0x3AAED0
SOURCE = OUTPUT + 0x200
SPEC = (
    (MOVE_VTABLE, 0x18, MOVE), (GEP_VTABLE, 0x18, ADDRESS), (VTABLE, 0x6F0, CMOV),
    (VTABLE, 0x888, LEA), (VTABLE, 0x890, REGISTER_MOVE), (VTABLE, 0x938, COND), (VTABLE, 0x920, INVERSE),
    (VTABLE, 0x440, 0x39E3F0), (VTABLE, 0x510, 0x3A0580), (VTABLE, 0x3D0, 0x39E1E0),
    (VTABLE, 0x3F0, 0x39E240), (VTABLE, 0x400, 0x39E2E0),
)
RANGES = {
    "lower_predicated_register_move": (MOVE, 0x116074D),
    "lower_predicated_address_computation": (ADDRESS, 0x11609C0),
    "convert_x86_move_to_conditional_move": (CMOV, 0x3A2A72),
    "insert_x86_operand": (0x3990E0, 0x3991D1),
    "build_x86_register_move": (REGISTER_MOVE, 0x3AB1C8),
    "build_x86_effective_address": (LEA, 0x3AB0AA),
    "get_default_x86_predicate": (COND, 0x39D4D6),
    "invert_x86_predicate": (INVERSE, 0x39DF0D),
    "get_region_frame_size": (0x85DB10, 0x85DB58),
    "x86_memory_load": (0x39E3F0, 0x39E45F),
    "read_x86_stack_access": (0x3A0580, 0x3A09A0),
    "x86_pop_test": (0x39E1E0, 0x39E1F7),
    "x86_pop_width": (0x39E240, 0x39E27C),
    "x86_push_width": (0x39E2E0, 0x39E31C),
    "x86_memory_access_width": (0x3A0490, 0x3A04F5),
}
DATA = ((0x3A2A74, 0x3A2AB7), (0x39DF10, 0x39DF50), (0x39E27C, 0x39E2BB), (0x39E31C, 0x39E351),
        (0x3A09A0, 0x3A0A97), (0x3A04F8, 0x3A0573))
EXTRA_OPCODES = {"MOV16rm": 0x9CB, "MOV32rm": 0x9DF, "MOV8rm": 0xA03}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, target in SPEC:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (base + target,)
    assert instructions[COND].operands[1].imm == 4
    for site, mnemonic, operands in (
        (0x116062B, "call", "qword ptr [rax + 0x890]"),
        (0x116075C, "cmp", "byte ptr [rcx + 0x68], 0"), (0x11607CE, "call", "0x85db10"),
        (0x11608EB, "cmp", "byte ptr [rbp + 0x69], r15b"), (0x3A08A3, "cmp", "ecx, 0x34"),
        (0x3A08A8, "cmp", "ecx, 0x3d"), (0x3A2A40, "call", "0x3990e0"), (0x3A2A4E, "call", "0x3990e0"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    jumps = struct.unpack("<7I", read_rva(image, 0x3A2A74, 28))
    selector = read_rva(image, 0x3A2A90, 39)
    accepted = {0x9CB + i: instructions[jumps[slot]].operands[1].imm for i, slot in enumerate(selector)
                if jumps[slot] != 0x3A2A57}
    expected = dict(zip((0x9CB, 0x9CC, 0x9DF, 0x9E0, 0x9F0, 0x9F1), range(0x4A1, 0x4AC, 2), strict=True))
    assert accepted == expected
    return dict(ranges=ranges, accepted_move_opcode_pairs=accepted, predicate=4,
                jump_table_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                   for start, end in DATA},
                synthetic_inputs=["staged operands, widths, and the stack remap", "runtime allocation"])


class ConditionalLoweringProbe(LowerListProbe):
    opcodes = {**LowerListProbe.opcodes, **EXTRA_OPCODES}

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        starts, kinds = 0x1B708D0, 0x1B83E80
        map_ranges(self.machine, image, ((starts, starts + 4 * OPCODE_COUNT),), UC_PROT_READ, reuse_pages=True)
        indexed = tuple(struct.unpack("<I", read_rva(image, starts + 4 * self.opcodes[name], 4))[0]
                        for name in ("MOV8rm", "MOV16rm", "MOV32rm", "MOV64rm"))
        map_ranges(self.machine, image, ((kinds + 2 * min(indexed), kinds + 2 * (max(indexed) + 8)),),
                   UC_PROT_READ, reuse_pages=True)
        for table, slot, target in SPEC:
            if table != VTABLE:
                map_ranges(self.machine, image, ((table, table + 0x20),), UC_PROT_READ, reuse_pages=True)
            self.put(table + slot, "Q", target)
        self.put(node(1) + 0x40, "Q", OWNER)
        self.put(REGION + 0x70, "Q", REMAP)
        self.put(CPU_LEVEL, "I", 0)

    def reset(self):
        self.heap_cursor, self.allocations = HEAP, {}
        self.put(OUTPUT, "QII", OUTPUT + 0x10, 0, 1)

    def lower_record(self, table, kind, fields, frame=(0, 0, False)):
        self.reset()
        record = self.reserve(0x30 + len(fields))
        self.put(record, "Q24xI4xQ", table, kind, node(1))
        self.machine.mem_write(record + 0x30, fields)
        spills, flags, top = frame
        self.put(REMAP, "Q", TOP if top else 0)
        self.put(REMAP + 0x10, "I", spills)
        self.put(REMAP + 0x30, "I", flags)
        return self.emit_record(table, record)

    def emit_record(self, table, record):
        self.input_addresses, self.lowered = {record: (1, 0)}, []
        function, = self.get(table + 0x18, "Q")
        result = self.call(function, ((UC_X86_REG_RCX, record), (UC_X86_REG_RDX, OUTPUT), (UC_X86_REG_R8, REGION)),
                           count=125_000) & 255
        vector, count, cap = self.get(OUTPUT, "QII")
        assert result in (0, 1) and count <= cap
        return bool(result), tuple(Instruction(*self.instruction(vector + i * 32)) for i in range(count))

    def convert_move(self, row, condition, allow_memory):
        self.reset()
        operands = self.reserve(16 * 12)
        self.put_instruction(SOURCE, operands, self.opcodes[row.opcode], row.flags, row.location, row.operands)
        self.put(SOURCE + 0x1C, "I", 12)
        self.put(CALL_STACK + 0x28, "2Q", 1, 0)
        result = self.call(CMOV, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, SOURCE), (UC_X86_REG_R8, condition),
                                 (UC_X86_REG_R9, int(allow_memory))), count=50_000) & 255
        assert result in (0, 1)
        return bool(result), Instruction(*self.instruction(SOURCE))


def compare(image):
    probe = ConditionalLoweringProbe(image)
    digest = hashlib.sha256()
    totals = dict(condition_inversions=0, direct_cases=0, accepted_direct=0, register_rows=0,
                  accepted_register=0, address_rows=0, accepted_address=0, partial_address=0,
                  symbolic_addresses=0, spill_rows=0, accepted_spill=0, predicated_spill_restores=0)
    regs = {name: probe.names.index(name) for name in ("AL", "CL", "AX", "CX", "EAX", "ECX", "RAX", "RCX", "RBP",
                                                       "R8", "R9", "RSP", "XMM0", "XMM1")}
    assert regs["RSP"] == STACK_REG
    for condition in range(16):
        assert probe.call(INVERSE, ((UC_X86_REG_RDX, condition),)) == condition ^ 1
        totals["condition_inversions"] += 1
    pairs = (("AL", "CL"), ("AX", "CX"), ("EAX", "ECX"), ("R8", "R9"), ("RBP", "RSP"),
             ("AL", "AX"), ("EAX", "RAX"), ("XMM0", "XMM1"))
    for (src, dest), mode in product(pairs, (0, 1, 2, 0x80)):
        source, destination = regs[src], regs[dest]
        expected = lower_predicated_register_move(source, destination, probe.widths, bool(mode))
        actual = probe.lower_record(MOVE_VTABLE, 2, struct.pack("<HHB3x", source, destination, mode))
        assert actual == (expected is not None, (expected,) if expected else ()), (src, dest, mode, actual, expected)
        digest.update(json.dumps(actual).encode())
        totals["register_rows"] += 1
        totals["accepted_register"] += expected is not None

    for (src, dest), condition, base, annotated, allow_memory in product(
        pairs[:4], (0, 4, 5, 15), (None, "RSP", "RBP", "RCX"), (False, True), (False, True),
    ):
        width = 8 * probe.widths[regs[src]]
        opcode = f"MOV{width}{'rm' if base else 'rr'}"
        rhs = ((REGISTER, regs[src]),) if base is None else (
            (REGISTER, regs[base]), (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, -24), (REGISTER, 0),
        )
        tail = ((MARKER, 0), (IMMEDIATE, 0x12345678)) if annotated else ()
        row = Instruction(opcode, 0x48, 0x1000 + condition, ((REGISTER, regs[dest]), *rhs, *tail))
        permitted = opcode in CONDITIONAL_MOVE_OPCODES and (base is None or allow_memory and base in ("RSP", "RBP"))
        expected = conditional_move_instruction(row, condition) if permitted else row
        actual = probe.convert_move(row, condition, allow_memory)
        assert actual == (permitted, expected), (row, allow_memory, actual, expected)
        digest.update(json.dumps(actual).encode())
        totals["direct_cases"] += 1
        totals["accepted_direct"] += permitted

    addresses = (MemoryAddress(STACK_REG, 1, 0, -24, 0, 0), MemoryAddress(regs["RBP"], 4, regs["RCX"], 192, 0, 0),
                 MemoryAddress(STACK_REG, 1, 0, 0, 0, SOURCE), MemoryAddress(0, 8, regs["RCX"], -19, 0, 0))
    for target, address, frame, mode in product(("R8", "R9", "EAX"), addresses, ((0, 0, False), (3, 9, True)),
                                                 (0, 1, 2, 0x100, 0x101)):
        destination = regs[target]
        fixture = struct.pack("<H6xI4xQI4xqI4xQH6x", destination, *address, mode)
        expected = lower_predicated_address(AddressComputation(destination, address), conversion_frame_size(*frame),
                                            STACK_REG, probe.widths, mode)
        actual = probe.lower_record(GEP_VTABLE, 4, fixture, frame)
        assert actual == expected, (target, address, frame, mode, actual, expected)
        digest.update(json.dumps(actual).encode())
        totals["address_rows"] += 1
        totals["accepted_address"] += actual[0]
        totals["partial_address"] += not actual[0] and bool(actual[1])
        totals["symbolic_addresses"] += bool(address.expression and actual[1])

    for register, restore, slot_index, mode in product((51, 56, 119), (False, True), (0, 1, 21), (0, 1, 0x100, 0x101)):
        slot = SOURCE + 0x100
        probe.put(slot + 0x20, "I", slot_index)
        row = lower_unconditional_spill(register, restore, slot_index, STACK_REG)
        if mode & 255:
            expected = conditional_move_instruction(row, 4 + int(bool(mode >> 8))) if restore else None
        else:
            expected = row
        fixture = struct.pack("<BxH4xQH6x", restore, register, slot, mode)
        actual = probe.lower_record(SPILL_RECORD, 5, fixture)
        assert actual == (expected is not None, (expected,) if expected else ()), (
            register, restore, slot_index, mode, actual, expected,
        )
        digest.update(json.dumps(actual).encode())
        totals["spill_rows"] += 1
        totals["accepted_spill"] += actual[0]
        totals["predicated_spill_restores"] += bool(restore and mode & 255)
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
