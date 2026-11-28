"""Check the native forward vectorizer's callee register inputs and stack predicate."""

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
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_index_vector import HEAP, IMMEDIATE, MARKER, REGISTER
from .audit_intel_icp_method_pairing import RANGES as TREE_RANGES, put_address_tree
from .audit_intel_liveness_refinement import LivenessRefinementProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_register_aliases import MRI
from .audit_intel_x86_shortening import BUILDER, DESCRIPTORS, MC_INFO, OPCODE_COUNT, OPCODE_INDEX, OPCODE_TEXT, VTABLE, map_ranges


INPUTS, STACK_PREDICATE, STRLEN = 0x831990, 0x831FB0, 0x172D390
STACK = 0x6F00000
RANGES = {
    "collect_abstract_callee_register_inputs": (INPUTS, 0x831CAD),
    "check_stack_and_frame_register_definitions": (STACK_PREDICATE, 0x8320D7),
    "collect_gpr_aliases_for_callee_values": (0x39FCE0, 0x39FFB6),
    "collect_vector_aliases_for_callee_values": (0x3A3130, 0x3A341C),
    "is_integer_zeroing_xor": (0x3A2FB0, 0x3A309D),
    "read_stack_and_frame_register_ids": (0x3A1050, 0x3A1066),
}
METHODS = ((0x638, 0x39FCE0), (0x778, 0x3A3130), (0x750, 0x3A2FB0),
           (0x538, 0x3A1050), (0x540, 0x3A1060))
GPR_ROOTS = (0x33, 0x35, 0x34, 0x3C, 0x37, 0x38, 0x36, *range(0x77, 0x7F))
VECTOR_ROOTS = tuple(range(0x87, 0x97))


class RegisterValue(NamedTuple):
    register: int
    marked: bool = True
    kind: int = 0x1D


class AbstractInstruction(NamedTuple):
    inputs: tuple[RegisterValue, ...]
    opcode: str | None = None
    operands: tuple[tuple[int, int], ...] = ()
    output: int | None = None
    register_write: bool = False


def observe(path, image, probe):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x831A23, "call", "qword ptr [rax + 0x638]"), (0x831A3B, "call", "qword ptr [rax + 0x778]"),
        (0x831AA4, "bt", "ecx, 0x1e"), (0x831ACF, "cmp", "byte ptr [rbp], 0x1d"),
        (0x831AE6, "call", "qword ptr [rax + 0x750]"), (0x831B0A, "cmp", "byte ptr [rbp + 0xe8], 0"),
        (0x831B37, "bt", "rcx, rdx"), (0x831BD8, "call", "0x283ad0"),
        (0x832004, "cmp", "byte ptr [rax + 0x84], 0"), (0x832029, "call", "qword ptr [rax + 0x538]"),
        (0x832044, "call", "qword ptr [rax + 0x540]"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    assert tuple(instructions[site].operands[1].imm for site in sorted(instructions)
                 if 0x39FCF9 <= site < 0x39FED1 and instructions[site].op_str.startswith("edx, 0x")) == GPR_ROOTS
    assert tuple(instructions[site].operands[1].imm for site in sorted(instructions)
                 if 0x3A3149 <= site < 0x3A3340 and instructions[site].op_str.startswith("edx, 0x")) == VECTOR_ROOTS
    for slot, target in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == image.OPTIONAL_HEADER.ImageBase + target
    return dict(ranges=ranges, gpr_roots=[probe.names[i] for i in GPR_ROOTS],
                vector_roots=[probe.names[i] for i in VECTOR_ROOTS],
                fixtures=["abstract instructions and register values", "native decoded XOR operands",
                          "runtime allocation and string length"])


class AbstractRegisterProbe(LivenessRefinementProbe):
    stack_pointer = STACK + 0x7808

    def __init__(self, image):
        super().__init__(image)
        code = (*RANGES.values(), TREE_RANGES["insert_mapping_node"], (STRLEN, STRLEN + 1))
        map_ranges(self.machine, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((OPCODE_TEXT, OPCODE_INDEX + 4 * OPCODE_COUNT),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(STACK, 0x8000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(STRLEN, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.strlen, begin=STRLEN, end=STRLEN)
        for slot, target in METHODS:
            self.put(VTABLE + slot, "Q", target)
        self.put(MC_INFO, "3Q", DESCRIPTORS, OPCODE_INDEX, OPCODE_TEXT)
        self.opcodes = {self.opcode_name(i): i for i in range(OPCODE_COUNT)}
        self.eligible = set().union(*(self.use_aliases[reg] for reg in (*GPR_ROOTS, *VECTOR_ROOTS)))

    def strlen(self, uc, address, size, data):
        pointer = uc.reg_read(UC_X86_REG_RCX)
        uc.reg_write(UC_X86_REG_RAX, bytes(uc.mem_read(pointer, 64)).index(0))

    def make_value(self, value):
        pointer = self.reserve(0x118)
        self.put(pointer, "B", value.kind)
        self.put(pointer + 0xE8, "B", value.marked)
        self.put(pointer + 0x110, "I", value.register)
        return pointer

    def make_instruction(self, row, split):
        count = len(row.inputs)
        if split:
            pointer = self.reserve(0x1A8) + 8
            uses = self.reserve(max(32, 32 * count))
            self.put(pointer - 8, "Q", uses)
        else:
            uses = self.reserve(0x1A0 + 32 * count)
            pointer = uses + 32 * count
        self.put(pointer + 4, "I", (1 << 30) if split else count)
        self.put(pointer + 0x160, "Q", count)
        for index, value in enumerate(row.inputs):
            self.put(uses + 32 * index, "Q", self.make_value(value))
        if row.opcode:
            native = self.reserve(32)
            operands = self.reserve(16 * len(row.operands)) if row.operands else 0
            self.put_instruction(native, operands, self.opcodes[row.opcode], 0, 0x5000, row.operands)
            self.put(pointer + 0x38, "Q", native)
        self.put(pointer + 0x84, "B", row.register_write)
        if row.output is not None:
            self.put(pointer + 0xD8, "Q", self.make_value(RegisterValue(row.output)))
        return pointer

    def prepare_abstract(self, bodies, split):
        self.heap_cursor, self.allocations = HEAP, {}
        context, function, abstract = (self.reserve(n) for n in (0x480, 0x500, 0x1A0))
        self.put(context + 0x3E8, "2Q", BUILDER, MRI)
        self.put(function + 0xA0, "Q", context)
        self.put(abstract + 0x190, "Q", function)
        members, instructions = [], []
        for body in bodies:
            block = self.reserve(0x20)
            rows = tuple(self.make_instruction(row, split) for row in body)
            instructions.extend(rows)
            begin = self.reserve(max(8, 8 * len(rows)))
            self.put(begin, f"{len(rows)}Q", *rows)
            self.put(block + 0x10, "2Q", begin, begin + 8 * len(rows))
            members.append(block)
        tree = self.reserve(0x30 * (1 + len(members)))
        put_address_tree(self, tree, enumerate(members), stride=0x30)
        self.put(abstract, "Q", tree)
        return abstract, tuple(instructions)

    def make_register_set(self):
        output, head = self.reserve(16), self.reserve(32)
        self.put(output, "2Q", head, 0)
        self.put(head, "3QH", head, head, head, 0x101)
        return output

    def read_register_set(self, output):
        head, count = self.get(output, "2Q")

        def walk(node):
            if node != head:
                left, _, right = self.get(node, "3Q")
                yield from walk(left)
                yield self.get(node + 0x1C, "I")[0]
                yield from walk(right)

        registers = tuple(walk(self.get(head + 8, "Q")[0]))
        assert count == len(registers)
        return registers

    def replay(self, bodies, split):
        abstract, _ = self.prepare_abstract(bodies, split)
        output = self.make_register_set()
        before = self.allocations.copy()
        self.call(INPUTS, ((UC_X86_REG_RDX, abstract), (UC_X86_REG_R8, output)), count=120_000)
        inputs = self.read_register_set(output)
        assert {key: size for key, size in self.allocations.items() if key in before} == before
        assert tuple(size for key, size in self.allocations.items() if key not in before) == (32,) * len(inputs)
        changes_frame = self.call(STACK_PREDICATE, ((UC_X86_REG_RDX, abstract),), count=30_000) & 255
        assert changes_frame in (0, 1)
        return inputs, bool(changes_frame)


def without_metadata(operands):
    return operands[:operands.index((MARKER, 0))] if (MARKER, 0) in operands else operands


def reference(bodies, eligible):
    registers, changes_frame = set(), False
    for body in bodies:
        for row in body:
            if row.register_write and row.output in (0x3D, 0x34):
                changes_frame = True
            uses = without_metadata(row.operands)[1:]
            xor_zero = row.opcode and row.opcode.startswith("XOR") and uses and uses[0][0] == REGISTER
            if xor_zero and all(operand == uses[0] for operand in uses):
                continue
            registers.update(value.register for value in row.inputs
                             if value.kind == 0x1D and value.marked and value.register in eligible)
    return tuple(sorted(registers)), changes_frame


def compare(probe):
    totals, witnesses = Counter(), []
    for register, split, marked, writes in product(range(len(probe.names)), (False, True), (False, True), (False, True)):
        row = AbstractInstruction((RegisterValue(register, marked),), output=register, register_write=writes)
        bodies = ((row,),)
        actual = probe.replay(bodies, split)
        assert actual == reference(bodies, probe.eligible), (register, split, marked, writes, actual)
        totals.update(register_cases=1, selected_values=len(actual[0]), stack_changes=actual[1])
        if probe.names[register] in ("AX", "RAX", "RBP", "RSP", "ESP", "XMM0", "YMM0", "XMM16", "EFLAGS") and marked and writes and not split:
            witnesses.append(dict(register=probe.names[register], selected=bool(actual[0]), changes_frame=actual[1]))
    eax, edx, ecx = ((REGISTER, probe.names.index(name)) for name in ("EAX", "EDX", "ECX"))
    xmm0, xmm1, xmm2 = ((REGISTER, probe.names.index(name)) for name in ("XMM0", "XMM1", "XMM2"))
    arguments = (RegisterValue(eax[1]), RegisterValue(edx[1]), RegisterValue(ecx[1], kind=1), RegisterValue(eax[1]))
    cases = {
        "XOR32rr": ((eax, eax, eax), (eax, eax, edx)),
        "ADD32rr": ((eax, eax, eax), (eax, eax, edx)),
        "VXORPSrr": ((xmm0, xmm1, xmm1), (xmm0, xmm1, xmm2)),
    }
    for (opcode, operand_sets), same_input, split, metadata in product(cases.items(), (0, 1), (False, True), (False, True)):
        operands = operand_sets[same_input]
        operands = (*operands, (MARKER, 0), (IMMEDIATE, 0x230002000000)) if metadata else operands
        candidate = AbstractInstruction(arguments, opcode, operands)
        for bodies in (((candidate,),), ((candidate, candidate), (), (AbstractInstruction((arguments[2],)),))):
            actual = probe.replay(bodies, split)
            assert actual == reference(bodies, probe.eligible), (opcode, operands, metadata, actual)
            totals.update(instruction_cases=1, selected_values=len(actual[0]), stack_changes=actual[1])
    for split in (False, True):
        assert probe.replay((), split) == ((), False)
        assert probe.replay(((AbstractInstruction((), register_write=True),),), split) == ((), False)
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
    probe = AbstractRegisterProbe(image)
    result = dict(sha256=digest, **observe(args.dll, image, probe), **compare(probe))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
