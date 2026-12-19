"""Replay the original if-conversion stage list and its instruction staging."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_R14, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP,
    UC_X86_REG_RSI, UC_X86_REG_RSP,
)

from ibot.reference.mispredict import CONVERSION_STAGES, conversion_stage_order, instruction_prefix
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_fetch import IndexFetchProbe
from .audit_intel_icp_index_vector import HEAP, RSP
from .audit_intel_mispredict_rewrite import OPCODES, rows
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import BUILDER, map_ranges


CREATE, EXECUTE, STOP, PREFIX, RECORD_VTABLE = 0x36A590, 0x369F50, 0x369F80, 0x857A70, 0x1D9EFD8
PIPELINE, REGION, STATE, NAME_RESULT, NODE, BLOCK, OWNER, FUNCTION, CONTEXT = (
    0x5300000 + offset for offset in (0, 0x200, 0x300, 0x400, 0x500, 0x600, 0x800, 0x900, 0xF00)
)
METHODS = (
    (0x1D9F148, 0x8622D0, 0x8622F0), (0x1D9F178, 0x862380, 0x8623A0), (0x1D9F160, 0x862340, 0x862360),
    (0x1D9F0A8, 0x85E090, 0x85E0B0), (0x1D9F0C0, 0x85EC80, 0x85ECA0), (0x1D9EFA8, 0x856070, 0x856090),
    (0x1D9EFC0, 0x856410, 0x856430), (0x1D9F0D8, 0x860670, 0x860690), (0x1D9F0F0, 0x860BB0, 0x860BD0),
)
RANGES = {
    "build_region_conversion_pipeline": (CREATE, 0x36A728),
    "append_stage": (0x36A730, 0x36A804),
    "move_pipeline_storage": (0x36A390, 0x36A407),
    "construct_legality_linearization_and_mov_stages": (0x861E70, 0x861F2E),
    "construct_memory_and_stack_stages": (0x85DBE0, 0x85DCDE),
    "construct_flags_stages": (0x855E80, 0x855EFE),
    "execute_stage_prefix": (EXECUTE, 0x369F84),
    "stage_block_instructions_before_first_branch": (PREFIX, 0x857B58),
    "grow_pipeline_storage": (0x2812A0, 0x2813BF),
    **{name + "_name": (reader, reader + 22) for name, (_, reader, _) in zip(CONVERSION_STAGES, METHODS, strict=True)},
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for name, (table, name_method, worker) in zip(CONVERSION_STAGES, METHODS, strict=True):
        assert struct.unpack("<3Q", read_rva(image, table, 24)) == (base + 0x28ED40, base + name_method, base + worker)
        assert image.get_string_at_rva(rip_target(instructions[name_method], 1)).decode() == name
        assert instructions[name_method + 7].operands[1].imm == len(name)
    assert rip_target(instructions[0x857AA1], 1) == RECORD_VTABLE
    for site, mnemonic, operands in (
        (0x369F6C, "call", "qword ptr [rax + 0x10]"), (0x369F71, "je", "0x369f80"),
        (0x369F7C, "mov", "byte ptr [rsi + 0x79], 1"),
        (0x857ACC, "call", "qword ptr [rax + 0x18]"), (0x857AD1, "jne", "0x857b26"),
        (0x857AEA, "mov", "dword ptr [rax + 0x20], ebp"), (0x857AF4, "mov", "qword ptr [rax + 0x30], rbx"),
        (0x857B30, "mov", "byte ptr [rsi + 0x18], 1"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, stages=[dict(name=name, vtable=table, worker=worker)
                                     for name, (table, _, worker) in zip(CONVERSION_STAGES, METHODS, strict=True)],
                synthetic_inputs=["stage return values, decoded block instructions and runtime allocation"])


class ConversionStagesProbe(IndexFetchProbe):
    def __init__(self, image):
        super().__init__(image)
        inherited = {"grow_pipeline_storage"}
        code = tuple(span for name, span in RANGES.items() if name not in inherited)
        map_ranges(self.machine, image, (*code, *((worker, worker + 1) for _, _, worker in METHODS)),
                   UC_PROT_READ | UC_PROT_EXEC)
        start, end = RANGES["grow_pipeline_storage"]
        self.machine.mem_write(start, read_rva(image, start, end - start))
        map_ranges(self.machine, image, tuple((table, table + 24) for table, _, _ in METHODS), UC_PROT_READ)
        self.machine.mem_map(PIPELINE, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(STATE + 0x18, "Q", PIPELINE)
        self.put(NODE, "Q", BLOCK)
        self.put(NODE + 0x40, "Q", OWNER)
        self.put(OWNER + 0x60, "Q", FUNCTION)
        self.put(FUNCTION + 0xA0, "Q", CONTEXT)
        self.put(CONTEXT + 0x3E8, "Q", BUILDER)
        self.workers = {}
        for name, (table, name_method, worker) in zip(CONVERSION_STAGES, METHODS, strict=True):
            self.put(table + 8, "2Q", name_method, worker)
            self.workers[worker] = name, table
            self.machine.mem_write(worker, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, self.run_worker, begin=worker, end=worker)

    def build(self):
        self.heap_cursor, self.allocations = HEAP, {}
        self.call(CREATE, ((UC_X86_REG_RCX, PIPELINE),), count=10_000)
        start, count, capacity = self.get(PIPELINE, "QII")
        assert 0 < count == len(METHODS) <= capacity and start != PIPELINE + 0x10
        names = []
        for index, pointer in enumerate(self.get(start, f"{count}Q")):
            table, = self.get(pointer, "Q")
            assert table == METHODS[index][0]
            method, = self.get(table + 8, "Q")
            self.call(method, ((UC_X86_REG_RCX, pointer), (UC_X86_REG_RDX, NAME_RESULT)))
            name, size = self.get(NAME_RESULT, "2Q")
            names.append(read_rva(self.image, name, size).decode())
        return tuple(names)

    def run_worker(self, uc, rva, size, data):
        name, table = self.workers[rva]
        assert self.get(uc.reg_read(UC_X86_REG_RCX), "Q") == (table,)
        assert uc.reg_read(UC_X86_REG_RDX) == REGION
        self.visits.append(name)
        uc.reg_write(UC_X86_REG_RAX, int(self.results[name]))

    def choose_stages(self, results, ready):
        self.results = dict(zip(CONVERSION_STAGES, results, strict=True))
        self.visits = []
        self.put(REGION + 0x79, "B", ready)
        for register, value in ((UC_X86_REG_RSP, RSP & -16), (UC_X86_REG_RSI, REGION),
                                (UC_X86_REG_R14, STATE), (UC_X86_REG_R12, 0)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(EXECUTE, STOP, count=4000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == STOP
        return tuple(self.visits), bool(self.get(REGION + 0x79, "B")[0])

    def stage_instructions(self, instructions):
        self.heap_cursor, self.allocations = HEAP, {}
        operands = tuple(self.reserve(16 * len(row.operands)) if row.operands else 0 for row in instructions)
        start = self.reserve(32 * len(instructions)) if instructions else 0
        self.put(BLOCK, "2Q", start, start + 32 * len(instructions))
        for index, (row, operand) in enumerate(zip(instructions, operands, strict=True)):
            address = start + 32 * index
            self.put_instruction(address, operand or address + 32, OPCODES[row.opcode], row.flags,
                                 row.location, row.operands)
        end = NODE + 0x50
        self.put(end, "2Q", end, end)
        self.put(NODE + 0x18, "B", 0)
        self.call(PREFIX, ((UC_X86_REG_RCX, NODE),), count=15_000)
        assert self.get(NODE + 0x18, "B") == (1,)
        current = self.get(end + 8, "Q")[0]
        prior = end
        output = []
        while current != end:
            record = current - 8
            assert self.allocations[record] == 0x38 and self.get(record, "Q")[0] == RECORD_VTABLE
            assert self.get(record + 0x20, "I") == (0,) and self.get(record + 0x28, "Q") == (NODE,)
            assert self.get(current, "Q") == (prior,)
            address, = self.get(record + 0x30, "Q")
            assert address == start + 32 * len(output)
            output.append(Instruction(*self.instruction(address)))
            prior, current = current, self.get(current + 8, "Q")[0]
        assert self.get(end, "Q") == (prior,)
        return tuple(output)


def compare(image):
    probe = ConversionStagesProbe(image)
    assert probe.build() == CONVERSION_STAGES
    digest = hashlib.sha256()
    totals = dict(pipeline_replays=0, stage_calls=0, fully_accepted=0, staged_blocks=0, regular_records=0)
    for flags, ready in product(product((False, True), repeat=len(CONVERSION_STAGES)), (False, True)):
        actual = probe.choose_stages(flags, ready)
        assert actual == conversion_stage_order(flags, ready)
        digest.update(json.dumps(actual).encode())
        totals["pipeline_replays"] += 1
        totals["stage_calls"] += len(actual[0])
        totals["fully_accepted"] += all(flags)

    for core, terminator, tail in product(("", "A", "CANL", "AAA", "NA" * 10), ("", "B", "J"), ("", "A", "CCLB")):
        instructions = rows(core + terminator + tail, 0x160)
        staged = probe.stage_instructions(instructions)
        assert staged == instruction_prefix(instructions, {"JCC_1", "JMP_1"})
        digest.update(json.dumps(staged).encode())
        totals["staged_blocks"] += 1
        totals["regular_records"] += len(staged)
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
