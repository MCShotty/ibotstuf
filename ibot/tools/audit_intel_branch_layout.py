"""Replay Intel's layout loop and its x86 branch re-encoding."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RDX

from ibot.reference.x86_relaxation import layout_uses_short_branch
from .audit_intel_function_data import BINARY_CONTEXT, CONTROLLER, EXPRESSIONS, MC_CONTEXT, META_HEAD, METADATA
from .audit_intel_function_data_emission import (
    BY_INSTRUCTION, FIRST_SYMBOL_MAP, IMAGE_BASE, LAYOUT_BASE, SECOND_SYMBOL_MAP, FunctionDataEmissionProbe,
)
from .audit_intel_icp_builders import VTABLE
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_emission import EMITTER_CODE, ENCODER_VTABLE, REGISTER_ENCODINGS
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, CODE, DESCRIPTORS, MASK64, READ_ONLY, TABLES, map_ranges


START, DONE = 0x15557D, 0x15659D
ITERATION, REENCODE = 0x1555D2, 0x15647E
ENCODE = 0x768A20
CONSTANT_EXPR = (0x2B8E60, 0x2B8F48)
RANGES = {
    "branch_layout_until_stable": (START, DONE),
    "resolve_symbol_to_layout_offset": (0x142620, 0x142AD5),
    "has_rip_operand": (0x39F180, 0x39F1AD),
    "is_direct_branch": (0x39B9C0, 0x39BA07),
    "is_indirect_branch": (0x39A0E0, 0x39A0EB),
    "is_call": (0x39A130, 0x39A175),
    "has_tail_call_annotation": (0x30E470, 0x30E537),
    "descriptor_branch_predicate": (0x2DB610, 0x2DB62B),
    "descriptor_indirect_and_call_predicates": (0x2DB690, 0x2DB6D0),
    "operand_bias": (0x2DB010, 0x2DB13B),
    "encoding_operand_bias": (0x2DB140, 0x2DB168),
    "needs_address_size": (0x2D9AF0, 0x2D9C83),
    "uses_16_bit_address_register": (0x2D9A50, 0x2D9AEB),
    "encode_instruction": (ENCODE, 0x768A9C),
    "write_symbol_fixup": (0x769B9E, 0x769C23),
}
METHODS = {
    VTABLE: {0x18: 0x39B9C0, 0x40: 0x39A0E0, 0xE0: 0x39A130, 0x4C8: 0x39F180},
    ANALYSIS_VTABLE: {0x18: 0x2DB610, 0x30: 0x2DB690, 0x38: 0x2DB6B0},
    ENCODER_VTABLE: {0x10: ENCODE},
}
RIP_METHODS = {0x4D0: 0x39F1B0, 0x4F0: 0x39F590, 0x5F0: 0x39A240}
RIP_CODE = (CODE["memory_operand"], (0x39F590, 0x39F6EA), (0x39A240, 0x39A2C2))
SETUP = 0x5000000
BUILDER, ANALYSIS, INSTRUCTION_INFO, ENCODER, SUBTARGET, REGISTER_INFO = (
    SETUP + offset for offset in (0, 0x100, 0x180, 0x200, 0x300, 0x500)
)
JCC, JMP = (0x797, 0x799), (0x7AB, 0x7AD)
BRANCH_OPCODES = (JCC, JMP)


class Branch(NamedTuple):
    kind: int
    target: int
    short: bool
    condition: int = 4


class Block(NamedTuple):
    preceding_bytes: int
    branches: tuple[Branch, ...] = ()
    alignment: int = 0
    optional_alignment: bool = False


def branch_encoding(kind, short, condition=4):
    if kind == 0:
        prefix = bytes((0x70 + condition,)) if short else bytes((0x0F, 0x80 + condition))
    else:
        prefix = b"\xeb" if short else b"\xe9"
    width = 1 if short else 4
    return prefix + bytes(width), len(prefix), (6 if short else 0x88), -width


def code_size(kind, short):
    return len(branch_encoding(kind, short)[0])


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x1555A7, "je", "0x15659d"), (0x155777, "sub", "r13, rcx"),
        (0x15642D, "call", "0x142620"), (0x1427A1, "cmp", "qword ptr [rcx + 0x30], r12"),
        (0x1427A5, "cmova", "rax, r15"), (0x1561CE, "cmp", "rax, 0x7f"),
        (0x1561EB, "cmp", "rdi, 0x81"), (0x15647E, "call", "qword ptr [r10 + 0x10]"),
        (0x156493, "mov", "qword ptr [rsi + 0x40], rax"),
        (0x156561, "add", "qword ptr [r12 + 0x10], rax"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    preferred = image.OPTIONAL_HEADER.ImageBase
    for table, slots in METHODS.items():
        for offset, entry in slots.items():
            assert struct.unpack("<Q", read_rva(image, table + offset, 8))[0] - preferred == entry
    return dict(ranges=ranges, encoder_code_sha256={
        name: hashlib.sha256(read_rva(image, start, stop - start)).hexdigest()
        for name, (start, stop) in EMITTER_CODE.items()
    }, synthetic_inputs=["initial block positions and ordering", "branch instructions and fixup descriptors",
                         "address maps and label expressions", "zero block alignment and fixed-size instructions"])


class NativeBranchLayout:
    def install_branch_layout(self, image, controller, context, *, extra_opcodes=()):
        self.machine.mem_map(SETUP, 0x1000)
        opcodes = tuple(opcode for family in BRANCH_OPCODES for opcode in family) + extra_opcodes
        descriptor_bytes = tuple((DESCRIPTORS - 32 * opcode, DESCRIPTORS - 32 * (opcode - 1)) for opcode in opcodes)
        vtable_slots = tuple((base + offset, base + offset + 8) for base, slots in METHODS.items() for offset in slots)
        register_tables = ((0x18038D0, 0x18038FF), (0x1803F50, 0x1803F7D),
                           (REGISTER_ENCODINGS, REGISTER_ENCODINGS + 0x308))
        map_ranges(self.machine, image, (*descriptor_bytes, *vtable_slots, *register_tables), UC_PROT_READ, reuse_pages=True)
        map_ranges(self.machine, image, RIP_CODE, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (TABLES["memory_operand_dispatch"], READ_ONLY["operand_descriptors"]),
                   UC_PROT_READ, reuse_pages=True)
        for base, slots in METHODS.items():
            for offset, entry in slots.items():
                self.put(base + offset, "Q", entry)
        for offset, entry in RIP_METHODS.items():
            self.put(VTABLE + offset, "Q", entry)
        self.put(controller + 0x220, "Q", context)
        self.put(controller + 0x2B0, "2Q", LAYOUT_BASE, IMAGE_BASE)
        self.put(controller + 0x328, "3Q", FIRST_SYMBOL_MAP, 0, SECOND_SYMBOL_MAP)
        self.put(controller + 0x358, "4Q", BY_INSTRUCTION, 0, META_HEAD, 0)
        self.put(context + 0x3B0, "Q", ENCODER)
        self.put(context + 0x3D0, "Q", SUBTARGET)
        self.put(context + 0x3E8, "Q", BUILDER)
        self.put(BUILDER, "Q", VTABLE)
        self.put(BUILDER + 0x50, "2Q", ANALYSIS, INSTRUCTION_INFO)
        self.put(ANALYSIS, "2Q", ANALYSIS_VTABLE, INSTRUCTION_INFO)
        self.put(INSTRUCTION_INFO, "Q", DESCRIPTORS)
        self.put(ENCODER, "3Q", ENCODER_VTABLE, INSTRUCTION_INFO, MC_CONTEXT)
        self.put(SUBTARGET + 0xE0, "2Q", 0, 2)
        self.put(MC_CONTEXT + 0xC0, "Q", REGISTER_INFO)
        self.put(REGISTER_INFO + 0x60, "Q", REGISTER_ENCODINGS)
        self.machine.hook_add(UC_HOOK_CODE, self.count_iteration, begin=ITERATION, end=ITERATION)
        self.machine.hook_add(UC_HOOK_CODE, self.record_reencode, begin=REENCODE, end=REENCODE)

    def count_iteration(self, uc, address, size, data):
        self.iterations += 1

    def record_reencode(self, uc, address, size, data):
        instruction = uc.reg_read(UC_X86_REG_RDX)
        self.changes.append((*self.coordinates[instruction], self.get(instruction, "I")[0]))

    def prepare_relative_instruction(self, opcode, target, data, field_offset, fixup_kind, displacement_addend,
                                     *, condition=None, instruction_operands=None):
        instruction, storage = self.reserve(32), self.reserve(0xA0)
        operand_storage, expr, addend = storage + 0x30, storage + 0x50, storage + 0x70
        self.put(target, "Q", 0)
        self.put(expr, "B7x2Q", 2, 0, target)
        if instruction_operands is None:
            operands = ((SYMBOL, expr),)
            if condition is not None:
                operands += ((IMMEDIATE, condition),)
        else:
            assert sum(kind == SYMBOL for kind, _ in instruction_operands) == 1
            operands = tuple((kind, expr if kind == SYMBOL else value) for kind, value in instruction_operands)
            operand_storage = self.reserve(16 * len(operands))
        for i, (kind, value) in enumerate(operands):
            self.put(operand_storage + 16 * i, "B7xQ", kind, value & MASK64)
        self.put(instruction, "IIQQII", opcode, 0, 0, operand_storage, len(operands), len(operands))
        self.put(storage, "B3xI3Q", 0, 0, 0, expr, addend)
        self.put(addend, "B15xq", 1, displacement_addend)
        descriptor, fixup, output = self.reserve(0x48), self.reserve(32 * 2), self.reserve(32)
        self.put(fixup, "QQI4xQ", expr if fixup_kind == 4 else storage, field_offset, fixup_kind, 0)
        self.put(descriptor, "QII3Q", fixup, 1, 2, output, len(data), 32)
        self.put(descriptor + 0x40, "Q", field_offset)
        self.machine.mem_write(output, data)
        return instruction, descriptor


class BranchLayoutProbe(NativeBranchLayout, FunctionDataEmissionProbe):
    code_ranges = {**FunctionDataEmissionProbe.code_ranges, **RANGES, **EMITTER_CODE,
                   "constant_expression": CONSTANT_EXPR}

    def __init__(self, image):
        super().__init__(image)
        self.install_branch_layout(image, CONTROLLER, BINARY_CONTEXT)

    def prepare_branch(self, branch, target):
        opcode = BRANCH_OPCODES[branch.kind][not branch.short]
        condition = branch.condition if branch.kind == 0 else None
        encoding = branch_encoding(branch.kind, branch.short, branch.condition)
        return self.prepare_relative_instruction(opcode, target, *encoding, condition=condition)

    def layout(self, blocks):
        self.cursor, self.allocations = HEAP, {}
        self.changes, self.coordinates, self.diagnostics, self.iterations = [], {}, [], 0
        self.put(FRAME + 0x298, "Q", METADATA)
        self.put(MC_CONTEXT + 0xE8, "2Q", EXPRESSIONS, EXPRESSIONS + 0x1000)
        labels = tuple(self.reserve(32) for _ in blocks)
        block_addresses = tuple(self.reserve(0xA0) for _ in blocks)
        array = self.reserve(8 * len(blocks))
        self.put(array, f"{len(blocks)}Q", *block_addresses)
        self.put(CONTROLLER + 0x228, "2Q", array, array + len(blocks) * 8)
        block_map, label_map = (self.reserve((len(blocks) + 1) * NODE_SIZE) for _ in range(2))
        self.put(METADATA, "2Q", block_map, len(blocks))
        put_address_tree(self, FIRST_SYMBOL_MAP, ())
        put_address_tree(self, label_map, zip(labels, block_addresses))
        self.put(CONTROLLER + 0x328, "4Q", FIRST_SYMBOL_MAP, 0, label_map, len(blocks))
        state, by_instruction, offset = [], [], 0
        for i, block in enumerate(blocks):
            meta, head = self.reserve(0x40), self.reserve((len(block.branches) + 1) * 0x30)
            size = block.preceding_bytes + sum(code_size(b.kind, b.short) for b in block.branches)
            padding = (-offset) % block.alignment if block.alignment else 0
            offset += padding
            self.put(meta + 4, "2I", block.alignment, padding)
            self.put(block_addresses[i] + 0x90, "2I", block.alignment, int(block.optional_alignment))
            branches = []
            for j, branch in enumerate(block.branches):
                instruction, descriptor = self.prepare_branch(branch, labels[branch.target])
                self.coordinates[instruction] = i, j
                branches.append((instruction, descriptor))
            by_instruction.extend(branches)
            put_address_tree(self, head, ((instruction, 0) for instruction, _ in branches))
            self.put(meta + 0x10, "5Q", size, offset, head, len(branches), i)
            state.append((meta, branches))
            offset += size
        instruction_map = self.reserve((len(by_instruction) + 1) * NODE_SIZE)
        put_address_tree(self, block_map, zip(block_addresses, (meta for meta, _ in state)))
        put_address_tree(self, instruction_map, by_instruction)
        self.put(CONTROLLER + 0x358, "3Q", instruction_map, len(by_instruction), block_map)
        self.run_span(START, DONE)
        assert not self.diagnostics

        outputs = []
        for block, (meta, branches) in zip(blocks, state):
            size, offset = self.get(meta + 0x10, "2Q")
            encoded = []
            for branch, (instruction, descriptor) in zip(block.branches, branches):
                fixup, count, capacity, output, length = self.get(descriptor, "QII2Q")
                assert count == 1 <= capacity
                opcode, = self.get(instruction, "I")
                short = opcode == BRANCH_OPCODES[branch.kind][0]
                assert opcode == BRANCH_OPCODES[branch.kind][not short]
                data, field_offset, kind, addend = branch_encoding(branch.kind, short, branch.condition)
                assert bytes(self.machine.mem_read(output, length)) == data
                expression, = self.get(fixup, "Q")
                right, = self.get(expression + 0x18, "Q")
                assert self.get(right + 0x10, "q") == (addend,)
                assert self.get(fixup + 8, "QI") == (field_offset, kind)
                assert self.get(descriptor + 0x40, "Q") == (field_offset,)
                encoded.append(short)
            outputs.append((size, offset, tuple(encoded)))
        return outputs, self.iterations, self.changes


def model_layout(blocks):
    short = [[branch.short for branch in block.branches] for block in blocks]
    sizes = [block.preceding_bytes + sum(code_size(branch.kind, branch.short) for branch in block.branches)
             for block in blocks]
    offsets = [sum(sizes[:i]) for i in range(len(blocks))]
    changes = []
    iterations = 0
    while True:
        iterations += 1
        assert iterations <= len(blocks) * 2 + 2
        prior_change_count = len(changes)
        current = 0
        for i, block in enumerate(blocks):
            delta = current - offsets[i]
            offsets[i] = current
            for j, branch in enumerate(block.branches):
                target = offsets[branch.target] + (delta if branch.target > i else 0)
                desired = layout_uses_short_branch(current, sizes[i], target)
                old = short[i][j]
                if desired != old:
                    sizes[i] += code_size(branch.kind, desired) - code_size(branch.kind, old)
                    changes.append((i, j, BRANCH_OPCODES[branch.kind][not desired]))
                    short[i][j] = desired
            current += sizes[i]
        if len(changes) == prior_change_count:
            break
    return [(size, offset, tuple(forms)) for size, offset, forms in zip(sizes, offsets, short)], iterations, changes


CASCADE = (
    Block(0, (Branch(0, 3, True),)), Block(0, (Branch(1, 4, True),)), Block(123), Block(20), Block(1),
)


def layout_cases():
    examples = (
        CASCADE,
        (Block(10, (Branch(1, 2, False), Branch(0, 1, False))), Block(123), Block(2)),
        (Block(10, (Branch(0, 2, True),)), Block(112, (Branch(1, 0, False),)), Block(3)),
    )
    cases = []
    for kind, short, padding in product(range(2), (False, True), (0, 120, 121, 122, 123, 124, 125, 126, 127, 128)):
        cases.extend((
            (Block(padding, (Branch(kind, 1, short),)), Block(1)),
            (Block(padding), Block(0, (Branch(kind, 0, short),))),
            (Block(padding, (Branch(kind, 0, short),)),),
        ))
    return (*cases, *examples)


def compare(image):
    probe = BranchLayoutProbe(image)
    counts = dict(cases=0, branches=0, layout_iterations=0, widened=0, shortened=0, cascades=0)
    for blocks in layout_cases():
        expected = model_layout(blocks)
        actual = probe.layout(blocks)
        assert actual == expected, (blocks, actual, expected)
        layout, iterations, changes = actual
        counts["cases"] += 1
        counts["branches"] += sum(len(block.branches) for block in blocks)
        counts["layout_iterations"] += iterations
        counts["widened"] += sum(opcode in (JCC[1], JMP[1]) for _, _, opcode in changes)
        counts["shortened"] += sum(opcode in (JCC[0], JMP[0]) for _, _, opcode in changes)
        counts["cascades"] += iterations > 2
        if blocks == CASCADE:
            assert iterations == 3 and changes == [(1, 0, JMP[1]), (0, 0, JCC[1])]
            counts["cascade_final_offsets"] = [offset for _, offset, _ in layout]
    return counts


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
