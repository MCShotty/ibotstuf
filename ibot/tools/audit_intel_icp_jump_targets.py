"""Replay Intel's target-address jump-table guards and fallback construction."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RDX

from ibot.reference.promotion import immediate_promotion_operands
from .audit_intel_icp_index_vector import (
    ANNOTATION, DESTINATIONS, FETCH_LOAD, IMMEDIATE, INPUT, LOCATION, MARKER, OPERANDS, REGISTER, SOURCE,
    SOURCE_COPY, SYMBOL,
)
from .audit_intel_icp_immediate_guards import ImmediateGuardProbe
from .audit_intel_icp_target_vector import ANNOTATION_VALUES, R10, R11, VTABLE, check_address_load
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target


MEMORY_SYMBOLS = INPUT + 0xF00
JUMP_TABLE = (3 << 56) | 0x12340
HELPERS = {
    "memory_displacement": (0x39F880, 0x39F8BA),
    "set_operand_symbol": (0x30E350, 0x30E46A),
    "symbol_expression": (0x39A2D0, 0x39A2D4),
}
METHODS = {
    "memory_displacement": (0x508, 0x39F880),
    "set_operand_symbol": (0x580, 0x30E350),
    "symbol_expression": (0x600, 0x39A2D0),
}
RANGES = {
    "find_index_register": (0x3B0688, 0x3B06B3),
    "mark_address_load": (0x3B0A55, 0x3B0A90),
    "memory_slot_guard": (0x3B0AFF, 0x3B0DAF),
    "branch_to_case": (0x3B111E, 0x3B1230),
    **HELPERS,
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, name in ((0x3B0688, b"JTIndexRegByTarget"), (0x3B0A5C, b"Mov64ImmToReg")):
        assert image.get_string_at_rva(rip_target(instructions[site], 1)) == name
    for site, mnemonic, operands in (
        (0x3B0CC2, "call", "qword ptr [rax + 0x508]"),
        (0x3B0CF1, "mov", "r10, qword ptr [rcx + 0x580]"),
        (0x3B0D0C, "call", "r10"),
        (0x3B11EA, "mov", "qword ptr [rbp + 0x128], 4"),
        (0x3B122B, "jmp", "0x3b1613"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    base = image.OPTIONAL_HEADER.ImageBase
    methods = {}
    for name, (slot, body) in METHODS.items():
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == base + body
        methods[name] = dict(vtable=VTABLE, slot=slot, rva=body)
    return dict(ranges=ranges, methods=methods)


class JumpTargetProbe(ImmediateGuardProbe):
    def __init__(self, image):
        super().__init__(image)
        for start, stop in HELPERS.values():
            self.machine.mem_write(start, read_rva(image, start, stop - start))
        for slot, body in METHODS.values():
            self.put(VTABLE + slot, "Q", body)

    def annotation_lookup(self, uc, address, size, data):
        name, length = self.get(uc.reg_read(UC_X86_REG_R8), "QQ")
        assert uc.reg_read(UC_X86_REG_RDX) == SOURCE
        assert (length, self.image.get_string_at_rva(name)) == (18, b"JTIndexRegByTarget")
        self.index_lookups += 1
        uc.reg_write(UC_X86_REG_RAX, ANNOTATION)

    def request_original_address(self, uc, address, size, data):
        name, length = self.get(uc.reg_read(UC_X86_REG_R8), "QQ")
        assert (length, self.image.get_string_at_rva(name)) == (13, b"Mov64ImmToReg")
        opcode = self.instruction(uc.reg_read(UC_X86_REG_RDX))[0]
        assert opcode in ("MOV64ri", "LEA64r")
        value = ANNOTATION_VALUES + len(self.annotation_values)
        self.put(value, "B", 0)
        self.annotation_values.append(value)
        uc.reg_write(UC_X86_REG_RAX, value)


def compare(probe):
    sources = (
        (0x7A7, ((REGISTER, R11),)),
        (0x7A4, ((REGISTER, R11), (IMMEDIATE, 8), (REGISTER, 0x33), (IMMEDIATE, -32), (REGISTER, 0))),
    )
    target_lists = (
        ((DESTINATIONS, 1 << 36),),
        ((DESTINATIONS, 1 << 36), (0, -96), (DESTINATIONS, 1 << 36)),
    )
    fetch_patterns = ((), (SOURCE, FETCH_LOAD, SOURCE_COPY, SOURCE))
    probe.put_instruction(FETCH_LOAD, OPERANDS + 0x100, 0x9EE, 1, LOCATION + 1,
                          ((REGISTER, R11), (IMMEDIATE, 42)))
    counts = dict(annotated_register=0, memory_slot=0, immediate=0, paired_methods=0, out_of_range=0)
    examples = {}
    for opcode, operands in sources:
        full_operands = (*operands, (MARKER, 0), (IMMEDIATE, JUMP_TABLE))
        for inst, data in ((SOURCE, OPERANDS), (SOURCE_COPY, OPERANDS + 0x200)):
            probe.put_instruction(inst, data, opcode, 0, LOCATION, full_operands)

        modes = (
            ("annotated_register", True, R10),
            ("immediate", False, 0), ("immediate", False, R10),
            ("paired_methods", True, R10), ("paired_methods", False, R10),
        )
        if opcode == 0x7A7:
            modes += (("memory_slot", True, 0),)
        cases = product(modes, target_lists, fetch_patterns, (False, True))
        for (mode, old, register), targets, fetch, relative in cases:
            methods = ()
            if mode == "paired_methods":
                methods = tuple((DESTINATIONS + 0x40, addend) for addend in (-128, 0, 512)[:len(targets)])
            memory_targets = tuple(MEMORY_SYMBOLS + 0x20 * i for i in range(len(targets)))
            probe.index_lookups = 0
            blocks = probe.run_targets(
                targets, fetch, relative, old_sequence=old, method_targets=methods,
                index_register=register, memory_targets=memory_targets,
            )
            assert probe.index_lookups == 1
            assert len(blocks) == len(targets) + 1 and tuple(label for label, _ in blocks) == (0, *probe.labels)
            assert len(probe.labels) == len(targets)
            assert len(probe.annotation_values) == (len(targets) if mode == "annotated_register" else 0)
            comparison_operands = immediate_promotion_operands(targets, methods)
            assert comparison_operands is not None
            for index, (symbol, address) in enumerate(targets):
                _, instructions = blocks[index]
                if mode == "annotated_register":
                    load, comparison, branch = instructions
                    scratch = (REGISTER, register)
                    check_address_load(probe, load, (symbol, address), scratch, relative)
                    compare_opcode = "CMP64rr" if len(operands) == 1 else "CMP64rm"
                    assert comparison == (compare_opcode, 0, LOCATION, (scratch, *operands))
                else:
                    comparison, branch = instructions
                    if mode == "memory_slot":
                        assert comparison[:3] == ("CMP64rm", 0, LOCATION)
                        args = comparison[3]
                        assert args[:4] == (*operands, (REGISTER, 0x3A), (IMMEDIATE, 1), (REGISTER, 0))
                        assert args[5:] == ((REGISTER, 0),)
                        assert probe.symbol_value(args[4]) == memory_targets[index]
                    else:
                        opcode_name = "CMP64ri32" if len(operands) == 1 else "CMP64mi32"
                        assert comparison[:3] == (opcode_name, 0, LOCATION) and comparison[3][:-1] == operands
                        probe.check_comparison_operand(comparison[3][-1], *comparison_operands[index])
                assert branch[:3] == ("JCC_1", 0, LOCATION) and branch[3][1:] == ((IMMEDIATE, 4),)
                probe.check_comparison_operand(branch[3][0], symbol, 0 if symbol else address)

            fallback = tuple(address for address in fetch if address != SOURCE) + (SOURCE,)
            assert blocks[-1][1] == tuple(probe.instruction(address) for address in fallback)
            counts[mode] += 1
            if opcode == 0x7A7 and len(targets) == 3 and fetch and not relative and old:
                examples[mode] = [[inst[0] for inst in code] for _, code in blocks]

        for offset, position in product((-(1 << 31) - 1, 1 << 31), range(3)):
            targets = list(target_lists[-1])
            targets[position] = (0, offset)
            probe.index_lookups = 0
            assert probe.run_targets(targets, (), False, old_sequence=False, index_register=R10) == ()
            assert probe.index_lookups == 1 and len(probe.labels) == position
            counts["out_of_range"] += 1
    assert examples.keys() == {"annotated_register", "memory_slot", "paired_methods"}
    return dict(cases=counts, register_examples=examples)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(JumpTargetProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
