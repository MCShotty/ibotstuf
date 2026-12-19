"""Replay the Intel image writer's lowering of function-data records."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
from typing import NamedTuple

import pefile
from unicorn import UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RBP, UC_X86_REG_RIP, UC_X86_REG_RSP,
    UC_X86_REG_XMM6,
)

from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import FRAME, SP, ProfileAttachmentProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target


LOWER, EXIT = 0x15350E, 0x153F90
POINTER_DATA, CONSTANT_DATA, OTHER_POINTER_DATA = 0x4D75, 0x4D76, 0x4D77
BLOCK_INITIALIZER = 0x1BF7B20
RANGES = {
    "dispatch_function_data_records": (LOWER, EXIT),
    "construct_data_block": (0x141970, 0x141ACF),
    "append_data_instruction": (0x141BB0, 0x141DB4),
    "move_data_instruction": (0x11B1E0, 0x11B2AA),
    "find_or_insert_block_descriptor": (0x141110, 0x141447),
    "find_or_insert_data_symbol": (0x141F00, 0x142015),
    "rebalance_data_symbol_tree": (0x141760, 0x141964),
    "append_block_pointer": (0xA0CC0, 0xA0E7B),
    "create_symbol_expression": (0x2B8F50, 0x2B9038),
    "move_instruction_storage": (0x1385B0, 0x13893B),
    "release_instruction_range": (0x11B4A0, 0x11B63F),
    "post_pass_writer_call": (0x18DB4E, 0x18DB5A),
}
DATA = 0x4E00000
CONTROLLER, BINARY_CONTEXT, MC_CONTEXT, ASM, FUNCTION, BLOCKS, DATA_BLOCKS, METADATA, SYMBOL_MAP, META_HEAD, SYMBOL_HEAD = (
    DATA + displacement for displacement in (0, 0x500, 0x1000, 0x1800, 0x2000, 0x2500, 0x2580, 0x2600, 0x2680, 0x2700, 0x2800)
)
LABELS, TARGETS, TARGET_MAP, INPUT_RECORDS, INPUT_PAYLOADS, EXPRESSIONS = (
    DATA + displacement for displacement in (0x3000, 0x3400, 0x3800, 0x4000, 0x4800, 0x5000)
)
SECTION = DATA + 0x6100
DENSE_CAPACITY = 16


class FunctionData(NamedTuple):
    kind: int
    target: int
    label: int
    payload: tuple[int, ...] = ()


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x141A20], 1) == BLOCK_INITIALIZER
    for site, mnemonic, operands in (
        (0x18DB55, "call", "0x14f410"), (0x153515, "mov", "rdx, qword ptr [rax + 0x38]"),
        (0x153534, "add", "rax, 0x28"), (0x15355C, "add", "rdx, 0x30"),
        (0x15364C, "movzx", "eax, byte ptr [rbp + 0xe0]"), (0x153656, "je", "0x1539c0"),
        (0x15365F, "je", "0x153870"), (0x153668, "jne", "0x153d10"),
        (0x153705, "mov", "dword ptr [rbp + 0x230], 0x4d77"),
        (0x15392D, "mov", "dword ptr [rbp + 0x230], 0x4d76"),
        (0x153A53, "cmp", "r11, rsi"), (0x153BA1, "mov", "dword ptr [rbp + 0x230], 0x4d75"),
        (0x153C1B, "call", "0x141bb0"), (0x153CCA, "mov", "dword ptr [rsi + 4], 8"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    initializer = hashlib.sha256(read_rva(image, BLOCK_INITIALIZER, 16)).hexdigest()
    return dict(ranges=ranges, block_initializer_sha256=initializer,
                synthetic_inputs=["function-data records", "symbol map", "writer state and allocator arena",
                                  "runtime memory allocation and movement"])


class FunctionDataProbe(ProfileAttachmentProbe):
    code_ranges = {**ProfileAttachmentProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(DATA, 0x7000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(BLOCK_INITIALIZER, read_rva(image, BLOCK_INITIALIZER, 16))
        self.put(CONTROLLER + 0x218, "QQ", SECTION, BINARY_CONTEXT)
        self.put(BINARY_CONTEXT + 0x360, "Q", MC_CONTEXT)
        self.put(MC_CONTEXT + 0xB8, "Q", ASM)
        self.put(FRAME + 0x3B8, "Q", FUNCTION - 0x28)
        self.put(FRAME + 0x3E0, "Q", CONTROLLER)
        self.put(FRAME + 0x278, "5Q", DATA_BLOCKS, SYMBOL_MAP, BLOCKS, 0, METADATA)
        self.put(FUNCTION + 0x2A8, "QIII", TARGET_MAP, 0, 0, DENSE_CAPACITY)

    def seed_records(self, records):
        self.machine.mem_write(LABELS, bytes(0x800))
        dense = [(0xFFFFFFFFFFFFF000, 0)] * DENSE_CAPACITY
        for record in records:
            if record.kind != 1:
                continue
            symbol = record.target
            index = ((symbol ^ (symbol >> 5)) >> 4) & (DENSE_CAPACITY - 1)
            step = 1
            while dense[index][0] not in (0xFFFFFFFFFFFFF000, symbol):
                index = (index + step) & (DENSE_CAPACITY - 1)
                step += 1
            dense[index] = symbol, FUNCTION
        self.put(TARGET_MAP, f"{DENSE_CAPACITY * 2}Q", *(value for bucket in dense for value in bucket))
        self.put(FUNCTION + 0x10, "3Q", INPUT_RECORDS, INPUT_RECORDS + len(records) * 48, INPUT_RECORDS + len(records) * 48)
        for i, record in enumerate(records):
            payload = INPUT_PAYLOADS + 0x80 * i if record.payload else 0
            end = payload + 8 * len(record.payload)
            if payload:
                self.put(payload, f"{len(record.payload)}Q", *record.payload)
            self.put(INPUT_RECORDS + 48 * i, "B7x5Q", record.kind, record.target, payload, end, end, record.label)

    def read_tree(self, head):
        root, = self.get(head + 8, "Q")
        pending, result = [root], {}
        while pending:
            node = pending.pop()
            if node == head:
                continue
            left, _, right, _, key, value = self.get(node, "QQQH6xQQ")
            assert key not in result
            result[key] = value
            pending.extend((left, right))
        return result

    def pointers(self, vector):
        begin, end, cap = self.get(vector, "3Q")
        assert begin <= end <= cap and (end - begin) % 8 == 0
        return self.get(begin, f"{(end - begin) // 8}Q") if begin else ()

    def lower(self, records, *, capacity, first_block, asm_flag):
        self.cursor, self.allocations, self.locked = HEAP, {}, False
        self.seed_records(records)
        self.put(CONTROLLER + 0x60, "Q", first_block)
        self.put(MC_CONTEXT + 0xE8, "2Q", EXPRESSIONS, EXPRESSIONS + 0x1000)
        self.put(ASM + 0x12, "B", asm_flag)
        self.machine.mem_write(FRAME + 0x230, bytes(0x50))
        self.put(FRAME + 0x240, "Q", FRAME + 0x250)
        self.put(FRAME + 0x278, "5Q", DATA_BLOCKS, SYMBOL_MAP, BLOCKS, 0, METADATA)
        block_storage = self.reserve(8 * capacity) if capacity else 0
        data_storage = self.reserve(0x100)
        self.put(CONTROLLER + 0x230, "Q", data_storage + 0x18)
        self.put(BLOCKS, "3Q", block_storage, block_storage, block_storage + 8 * capacity)
        self.put(DATA_BLOCKS, "3Q", data_storage, data_storage, data_storage + 0x100)
        for header, sentinel in ((METADATA, META_HEAD), (SYMBOL_MAP, SYMBOL_HEAD)):
            self.put(header, "2Q", sentinel, 0)
            put_address_tree(self, sentinel, ())
        for register, value in (
            (UC_X86_REG_RSP, SP), (UC_X86_REG_RBP, FRAME), (UC_X86_REG_R12, FRAME + 0x230),
            (UC_X86_REG_R13, FRAME + 0x2A0), (UC_X86_REG_R14, FRAME + 0x2A0),
            (UC_X86_REG_R15, FRAME + 0x1E8), (UC_X86_REG_XMM6, 0),
        ):
            self.machine.reg_write(register, value)
        self.machine.emu_start(LOWER, EXIT, count=300_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == EXIT
        output = self.pointers(BLOCKS)
        assert output == self.pointers(DATA_BLOCKS) and len(output) == len(records)
        assert self.get(CONTROLLER + 0x60, "Q") == (first_block or (output[0] if output else 0),)
        lookup = self.read_tree(SYMBOL_HEAD)
        assert lookup == {record.label: block for record, block in zip(records, output)}
        metadata = self.read_tree(META_HEAD)
        assert set(metadata) == set(output)
        lowered = []
        for record, block in zip(records, output):
            assert self.get(record.label, "Q") == (SECTION,)
            assert self.get(block + 0x68, "2Q") == (FUNCTION, record.label)
            descriptor = metadata[block]
            assert self.get(descriptor, "B3xI") == (1, 8)
            assert self.get(descriptor + 0x30, "Q") == (3,)
            head, = self.get(descriptor + 0x20, "Q")
            assert self.get(head, "3QH") == (head, head, head, 0x101)
            begin, end, cap = self.get(block, "3Q")
            assert begin <= end <= cap and (end - begin) % 32 == 0
            instructions = []
            for instruction in range(begin, end, 32):
                opcode, _, _, operand, count, capacity = self.get(instruction, "IIQQII")
                assert 1 == count <= capacity
                kind, value = self.get(operand, "B7xQ")
                if kind == SYMBOL:
                    expr_kind, flags, source_loc, value = self.get(value, "B3xI2Q")
                    assert (expr_kind, flags, source_loc) == (2, asm_flag << 16, 0)
                else:
                    assert kind == IMMEDIATE
                instructions.append((opcode, kind, value))
            lowered.append(tuple(instructions))
        return tuple(lowered)


def compare(image):
    probe = FunctionDataProbe(image)
    slots = tuple(LABELS + 0x40 * i for i in range(5))
    targets = tuple(TARGETS + 0x100 * i for i in range(4))
    cases = (
        (), (FunctionData(1, targets[0], slots[0]),),
        (FunctionData(2, 0, slots[0], ()),), (FunctionData(3, targets[1], slots[1]),),
        (FunctionData(2, 0, slots[2], (1, 0, (1 << 64) - 1, 0x2345)),),
        (FunctionData(2, 0, slots[3], (9, 10, 11)), FunctionData(1, targets[2], slots[2]),
         FunctionData(3, targets[3], slots[4]), FunctionData(1, targets[2], slots[2])),
    )
    counts = dict(cases=0, pointer_records=0, constant_records=0, other_pointer_records=0, data_instructions=0)
    for records, capacity, prior, asm_flag in product(cases, (0, 8), (0, 0x4F00000), (0, 1)):
        result = probe.lower(records, capacity=capacity, first_block=prior, asm_flag=asm_flag)
        for record, emitted in zip(records, result):
            expected = {
                1: ((POINTER_DATA, SYMBOL, record.target),),
                2: tuple((CONSTANT_DATA, IMMEDIATE, word) for word in record.payload),
                3: ((OTHER_POINTER_DATA, SYMBOL, record.target),),
            }[record.kind]
            assert emitted == expected, (record, emitted, expected)
            counts[{1: "pointer_records", 2: "constant_records", 3: "other_pointer_records"}[record.kind]] += 1
            counts["data_instructions"] += len(emitted)
        counts["cases"] += 1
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
