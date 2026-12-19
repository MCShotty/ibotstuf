"""Replay the original inliner's candidate summary with native x86 size estimates."""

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

from ibot.reference.inline_traversal import InlineInstruction, inline_candidate_summary
from .audit_intel_icp_aggressive_index import MRI, NATIVE as REGISTER_CODE, REGISTER_DATA, SUPER_REGISTERS
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL, TEMP_LABEL, IndexVectorProbe
from .audit_intel_inline_traversal import CALL_SIZE, SUMMARY
from .audit_intel_mispredict_admission import RANGES as LAST_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_nop_padding import length_annotation
from .audit_intel_split_profile_call_graph import METHODS as CALL_METHODS, RANGES as CALL_RANGES
from .audit_intel_x86_emission import EMIT_CONTEXT, ENCODER, EXPRESSION_ARENA, initialize_encoder
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, BUILDER, OPCODE_COUNT, SUBTARGET, VTABLE, map_ranges


NON_LEAF = 0x2208F90
STACK, OUTPUT, CONTEXT, FUNCTION = (0x59A0000, 0x59A8000, 0x59A8100, 0x59A8600)
SYMBOL_PLACEHOLDER = 0xDEAD
FLAGS = ((0x105, "B", 0), (0xFF, "B", 0), (0xE8, "I", 0), (0x3B0, "Q", 0), (0xF9, "B", 0), (0xF8, "B", 1))
RANGES = {
    "summarize_inline_candidate": (SUMMARY, 0x368578),
    "representative_direct_call_size": (CALL_SIZE, 0x3660EC),
    "measure_single_instruction": (0x365680, 0x36578F),
    "find_last_non_pseudo": (0x365790, 0x3657B9),
    "read_encoded_length_annotation": (0x30ED60, 0x30EDF9),
    "stack_pointer_register": (0x3A1050, 0x3A1056),
    "test_pop_opcode": (0x39E1E0, 0x39E1F7),
    "pop_size_switch": (0x39E240, 0x39E27C),
    "test_push_opcode": (0x39E2C0, 0x39E2D7),
    "push_size_switch": (0x39E2E0, 0x39E31C),
    "instruction_modifies_register": (0x310910, 0x31092D),
    "instruction_uses_register": (0x310930, 0x310A08),
    "is_return": (0x39A180, 0x39A18B),
    "descriptor_is_return": (0x2DB6D0, 0x2DB6EB),
    "make_direct_call": (0x3ADF10, 0x3ADF81),
    "non_leaf_option": (0x211D38, 0x211D7F),
    **{name: CALL_RANGES[name] for name in ("is_call_or_tail_call", "is_native_call", "has_tail_call_annotation")},
    **{name: LAST_RANGES[name] for name in ("last_non_pseudo_instruction", "x86_is_pseudo")},
    **{name: REGISTER_CODE[name] for name in ("register_definitions", "super_register_query")},
}
DATA = (*REGISTER_DATA, (0x39E27C, 0x39E2BB), (0x39E31C, 0x39E351))
METHODS = (*CALL_METHODS[:2],
           (VTABLE, 0x68, 0x39A110), (VTABLE, 0xE8, 0x39A180), (ANALYSIS_VTABLE, 0x40, 0x2DB6D0),
           (VTABLE, 0x538, 0x3A1050), (VTABLE, 0x3D0, 0x39E1E0), (VTABLE, 0x3F8, 0x39E2C0),
           (VTABLE, 0x3F0, 0x39E240), (VTABLE, 0x400, 0x39E2E0),
           (VTABLE, 0x6A8, 0x310910), (VTABLE, 0x6B0, 0x310930), (VTABLE, 0x810, 0x3ADF10))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    name = image.get_string_at_rva(rip_target(instructions[0x211D38], 1)).decode("ascii")
    assert name == "inline-non-leaf-functions"
    assert instructions[0x211D78].operands[1].imm == 0
    assert rip_target(instructions[0x211D78], 0) == rip_target(instructions[0x3682C9], 0) == NON_LEAF
    for table, slot, method in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + method
    for site, mnemonic, operands in (
        (0x366098, "call", f"{TEMP_LABEL:#x}"), (0x3660B8, "call", "0x365680"),
        (0x3682A5, "call", "0x30e470"), (0x3682BF, "call", "qword ptr [rax + 0xe0]"),
        (0x3682DF, "call", "qword ptr [rax + 0x3f8]"), (0x3682F6, "call", "qword ptr [rax + 0x3d0]"),
        (0x368310, "call", "qword ptr [rax + 0x6a8]"), (0x36832A, "call", "qword ptr [rax + 0x6b0]"),
        (0x3683BD, "call", "qword ptr [rax + 0x68]"), (0x3683D7, "call", "0x30ed60"),
        (0x3684D9, "call", "0x365790"), (0x368519, "call", "0x365680"), (0x36851E, "sub", "r14d, eax"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    data_hashes = {hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest() for start, end in DATA}
    return dict(ranges=ranges, data_hashes=data_hashes, builder_methods=METHODS,
                inline_non_leaf=dict(name=name, rva=NON_LEAF, default=False),
                fixtures=["owned instruction lists and raw function eligibility fields",
                          "x86-64 encoder and register metadata objects", "temporary symbol and runtime services"])


class Code(NamedTuple):
    opcode: str
    operands: tuple[tuple[int, int], ...]
    expected: InlineInstruction


def install_native_candidate_worker(probe, image):
    page = NON_LEAF & -0x1000
    if not any(start <= page <= end for start, end, _ in probe.machine.mem_regions()):
        probe.machine.mem_map(page, 0x1000, UC_PROT_READ)
    initialize_encoder(probe, image)
    map_ranges(probe.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    map_ranges(probe.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
    for table, slot, method in METHODS:
        probe.put(table + slot, "Q", method)
    probe.put(BUILDER + 0x60, "Q", MRI)
    probe.put(MRI, "Q", REGISTER_DATA[0][0])
    probe.put(MRI + 0x30, "Q", SUPER_REGISTERS)


class InlineCandidateProbe(IndexVectorProbe):
    stack_pointer = STACK + 0x7808

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(STACK, 0x9000, UC_PROT_READ | UC_PROT_WRITE)
        install_native_candidate_worker(self, image)
        self.put(CONTEXT + 0x3B0, "Q", ENCODER)
        self.put(CONTEXT + 0x3D0, "Q", SUBTARGET)
        self.put(CONTEXT + 0x360, "Q", EMIT_CONTEXT)
        self.put(CONTEXT + 0x3E8, "Q", BUILDER)
        self.put(EMIT_CONTEXT + 0xB8, "Q", OUTPUT + 0x20)
        self.machine.hook_add(UC_HOOK_CODE, self.note_encoding, begin=0x768A20, end=0x768A20)
        self.opcodes = {self.opcode_name(i): i for i in range(OPCODE_COUNT)}

    def create_temp_label(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == EMIT_CONTEXT
        self.temp_labels += 1
        uc.reg_write(UC_X86_REG_RAX, self.symbol)

    def note_encoding(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == ENCODER
        self.encodings += 1

    def reset(self):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.symbol, self.expression = self.reserve(0x30), self.reserve(0x20)
        self.put(self.expression, "B7xQQ", 2, 0, self.symbol)
        self.put(EMIT_CONTEXT + 0xE8, "2Q", EXPRESSION_ARENA, EXPRESSION_ARENA + 0x400)
        self.encodings, self.temp_labels = 0, 0

    def summarize(self, blocks, *, non_leaf, reject):
        self.reset()
        self.put(FUNCTION + 0xA0, "Q", CONTEXT)
        self.put(NON_LEAF, "B", int(non_leaf))
        for offset, fmt, value in FLAGS:
            self.put(FUNCTION + offset, fmt, value ^ int(offset == reject))
        owned = self.reserve(8 * len(blocks)) if blocks else 0
        self.put(FUNCTION + 0x3E0, "Q2I", owned, len(blocks), len(blocks))
        for i, rows in enumerate(blocks):
            block, code = self.reserve(0x100), self.reserve(32 * len(rows)) if rows else 0
            self.put(owned + 8 * i, "Q", block)
            self.put(block, "3Q", code, code + 32 * len(rows), code + 32 * len(rows))
            self.put(block + 0x68, "Q", FUNCTION)
            for j, (opcode, operands, _) in enumerate(rows):
                operands = tuple((kind, self.expression if kind == SYMBOL else value) for kind, value in operands)
                self.put_instruction(code + 32 * j, self.reserve(16 * len(operands)) if operands else 0,
                                     self.opcodes[opcode], 0, 0x5240 + j, operands)
        allocations = self.allocations.copy()
        result = self.call(SUMMARY, ((UC_X86_REG_RCX, OUTPUT), (UC_X86_REG_RDX, FUNCTION)), count=140_000)
        assert result == OUTPUT and self.allocations == allocations
        admitted, size, tail_only = self.get(OUTPUT, "B3xIB")
        assert admitted in (0, 1) and tail_only in (0, 1)
        if not admitted:
            assert (size, tail_only, self.encodings) == (0, 1, 0)
            return None
        return size, bool(tail_only)

    def representative_call_size(self):
        self.reset()
        return self.call(CALL_SIZE, ((UC_X86_REG_RCX, CONTEXT),), count=20_000)


def compare(image):
    probe = InlineCandidateProbe(image)
    rax, eax, ax, al = ((REGISTER, reg) for reg in (0x33, 0x16, 0x03, 0x02))
    rsp, esp, sp, spl = ((REGISTER, reg) for reg in (0x3D, 0x21, 0x41, 0x43))
    symbol = ((SYMBOL, SYMBOL_PLACEHOLDER),)
    tail = ((MARKER, 0), (IMMEDIATE, (4 << 56) | 1))
    nop = Code("NOOP", (), InlineInstruction(1))
    annotated = Code("NOOP", ((MARKER, 0), length_annotation(17)), InlineInstruction(17))
    pseudo = Code("CFI_INSTRUCTION", ((IMMEDIATE, 0),), InlineInstruction(0, pseudo=True))
    ret = Code("RET64", (), InlineInstruction(1, returns=True))
    call = Code("CALL64pcrel32", symbol, InlineInstruction(5, calls=True, accesses_stack_pointer=True))
    jump = Code("JMP_4", symbol + tail, InlineInstruction(5, tail=True, calls=True))
    forms = {
        "nop": nop, "annotated_nop": annotated, "pseudo": pseudo, "return": ret, "call": call,
        "tail_jump": jump,
        "tail_marked_return": Code("RET64", tail, InlineInstruction(1, returns=True, tail=True)),
        "push": Code("PUSH64r", (rax,), InlineInstruction(1, push_or_pop=True, accesses_stack_pointer=True)),
        "pop": Code("POP64r", (rax,), InlineInstruction(1, push_or_pop=True, accesses_stack_pointer=True)),
        "stack_read": Code("MOV64rr", (rax, rsp), InlineInstruction(3, accesses_stack_pointer=True)),
        "stack_write": Code("MOV64rr", (rsp, rax), InlineInstruction(3, accesses_stack_pointer=True)),
        "esp": Code("MOV32rr", (eax, esp), InlineInstruction(2, accesses_stack_pointer=True)),
        "sp": Code("MOV16rr", (ax, sp), InlineInstruction(3, accesses_stack_pointer=True)),
        "spl": Code("MOV8rr", (al, spl), InlineInstruction(3, accesses_stack_pointer=True)),
        "stack_memory": Code("MOV64rm", (rax, rsp, (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, 16), (REGISTER, 0)),
                             InlineInstruction(5, accesses_stack_pointer=True)),
    }
    totals, witnesses = Counter(), []

    def verify(blocks, non_leaf, reject=None):
        expected = inline_candidate_summary(tuple(tuple(row.expected for row in block) for block in blocks),
                                            admitted=reject is None, inline_non_leaf=non_leaf)
        actual = probe.summarize(blocks, non_leaf=non_leaf, reject=reject)
        assert actual == expected, (blocks, non_leaf, reject, actual, expected)
        totals.update(cases=1, candidates=int(actual is not None), tail_only=int(bool(actual and actual[1])),
                      encoded_instructions=probe.encodings)
        return actual

    for (name, base), non_leaf in product(forms.items(), (False, True)):
        result = verify(((base,),), non_leaf)
        witnesses.append(dict(opcode_case=name, inline_non_leaf=non_leaf, size=result[0], tail_only=result[1]))
        for suffix, two_blocks in product(((), (ret,), (ret, pseudo), (ret, nop), (annotated,)), (False, True)):
            blocks = ((base,), suffix) if two_blocks else ((base, *suffix),)
            verify(blocks, non_leaf)
    for blocks, non_leaf, reject in product(((), ((),), ((pseudo,),), ((call,), (ret,))), (False, True),
                                           (None, *(offset for offset, _, _ in FLAGS))):
        verify(blocks, non_leaf, reject)
    call_size = probe.representative_call_size()
    assert call_size == 5 and probe.encodings == probe.temp_labels == 1
    return dict(comparisons=dict(totals), candidate_witnesses=witnesses, representative_direct_call_size=call_size)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
