"""Replay Intel's register-move conversion on native if-conversion instruction lists."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.mispredict import RegisterMove, build_nested_regions, instruction_prefix, simple_register_move, walk_region
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_mispredict_legality import REGION
from .audit_intel_mispredict_predicates import PredicateProbe
from .audit_intel_mispredict_region_entry import OWNER, block, node
from .audit_intel_mispredict_stages import PREFIX, RECORD_VTABLE, RANGES as STAGING_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, VTABLE, map_ranges


STAGE, WORKER, MOVE_VTABLE, CLASSIFIER = 0x862360, 0x863B40, 0x1D9F128, 0x3A0FA0
METHODS = ((0x530, CLASSIFIER), (0x538, 0x3A1050), (0x540, 0x3A1060))
SOURCE, OUTPUT = REGION + 0x1400, REGION + 0x1500
MOVE_OPCODES = {
    "MOV8rr": 0xA05, "MOV16rr": 0x9CC, "MOV32rr": 0x9E0, "MOV64rr": 0x9F1, "LEAVE": 0x830, "LEAVE64": 0x831,
}
OPCODES = {
    **MOVE_OPCODES,
    "MOV32rr_REV": 0x9E1, "MOV64rm": 0x9F0, "MOV64ri": 0x9EE, "NOOP": 0xB04, "JCC_1": 0x797, "JMP_1": 0x7AB,
}
RANGES = {
    "convert_simple_moves_stage": (STAGE, 0x862373),
    "rewrite_region_move_records": (WORKER, 0x864280),
    "recognize_simple_moves": (CLASSIFIER, 0x3A104B),
    "stack_pointer_register": (0x3A1050, 0x3A1056),
    "frame_pointer_register": (0x3A1060, 0x3A1066),
    "stage_block_instructions_before_first_branch": STAGING_RANGES["stage_block_instructions_before_first_branch"],
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for slot, target in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8)) == (base + target,)
    assert struct.unpack("<Q", read_rva(image, 0x1D9F160 + 16, 8)) == (base + STAGE,)
    assert rip_target(instructions[0x86406A], 1) == MOVE_VTABLE
    for site, mnemonic, operands in (
        (0x86236B, "xor", "r9d, r9d"), (0x863E47, "je", "0x863f16"), (0x863E9F, "cmp", "dword ptr [r14 + 0x20], r13d"),
        (0x863EDA, "call", "qword ptr [rax + 0x530]"), (0x86405F, "mov", "dword ptr [rax + 0x20], 2"),
        (0x864089, "mov", "word ptr [rdx + 0x30], ax"), (0x864094, "mov", "word ptr [rdx + 0x32], ax"),
        (0x3A1033, "mov", "word ptr [r9], cx"), (0x3A1041, "mov", "word ptr [r8], cx"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    names, _, _ = decode_aliases(image)
    assert (names[0x34], names[0x3D]) == ("RBP", "RSP")
    return dict(ranges=ranges, move_opcodes=MOVE_OPCODES, mov_record_vtable=MOVE_VTABLE,
                synthetic_inputs=["decoded instructions, graph, postdominators and boundary nodes",
                                  "region membership and runtime memory services"])


class SimpleMovesProbe(PredicateProbe):
    opcodes = OPCODES

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for slot, method in METHODS:
            self.put(VTABLE + slot, "Q", method)
        self.classifier_calls = None
        self.machine.hook_add(UC_HOOK_CODE, self.note_classifier, begin=CLASSIFIER, end=CLASSIFIER)
        assert all(self.opcode_name(code) == name for name, code in self.opcodes.items())

    def note_classifier(self, uc, address, size, data):
        if self.classifier_calls is not None:
            builder, instruction, _, _ = self.arguments()
            assert builder == BUILDER
            self.classifier_calls.append(self.move_ids[instruction])

    def registers(self, opcode, operands):
        self.put_instruction(SOURCE, SOURCE + 0x20, opcode, 0, 0, operands)
        self.put(OUTPUT, "2H", 0xFFFF, 0xFFFF)
        result = self.call(CLASSIFIER, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, SOURCE),
                                       (UC_X86_REG_R8, OUTPUT), (UC_X86_REG_R9, OUTPUT + 2))) & 255
        assert result in (0, 1)
        words = self.get(OUTPUT, "2H")
        if result:
            return RegisterMove(*words)
        assert words == (0xFFFF, 0xFFFF)
        return None

    def stage_blocks(self, blocks):
        self.move_ids = {}
        for label, rows in blocks.items():
            start = self.reserve(32 * len(rows)) if rows else 0
            for index, row in enumerate(rows):
                address = start + index * 32
                operand_data = self.reserve(16 * len(row.operands)) if row.operands else 0
                self.put_instruction(address, operand_data, self.opcodes[row.opcode], row.flags, row.location, row.operands)
                self.move_ids[address] = label, index
            self.put(block(label), "2Q", start, start + 32 * len(rows))
            self.put(node(label) + 0x40, "Q", OWNER)
            sentinel = node(label) + 0x50
            self.put(sentinel, "2Q", sentinel, sentinel)
            self.call(PREFIX, ((UC_X86_REG_RCX, node(label)),), count=20_000)
        return self.read_blocks(blocks)

    def read_blocks(self, blocks):
        result = {}
        for label in blocks:
            sentinel = node(label) + 0x50
            cursor, = self.get(sentinel + 8, "Q")
            previous = sentinel
            records = []
            while cursor != sentinel:
                address = cursor - 8
                assert self.get(cursor, "Q") == (previous,)
                table, kind, owner = self.get(address, "Q24xI4xQ")
                assert owner == node(label)
                records.append((address, self.read_record(address, kind, table, label)))
                previous, cursor = cursor, self.get(cursor + 8, "Q")[0]
            assert self.get(sentinel, "Q") == (previous,)
            result[label] = tuple(records)
        return result

    def read_record(self, address, kind, table, label):
        assert self.allocations[address] == 0x38
        if kind == 0:
            assert table == RECORD_VTABLE
            pointer, = self.get(address + 0x30, "Q")
            assert self.move_ids[pointer][0] == label
            return Instruction(*self.instruction(pointer))
        assert (kind, table) == (2, MOVE_VTABLE)
        source, destination, mode = self.get(address + 0x30, "2HB")
        assert mode == 0
        return RegisterMove(source, destination)

    def convert(self, blocks, exit_block, endpoints):
        self.classifier_calls = []
        if endpoints:
            result = self.call(WORKER, ((UC_X86_REG_RCX, node(0)), (UC_X86_REG_RDX, node(exit_block)),
                                        (UC_X86_REG_R8, REGION), (UC_X86_REG_R9, 1)), count=75_000)
        else:
            result = self.call(STAGE, ((UC_X86_REG_RDX, REGION),), count=75_000)
        assert result & 255 == 1
        return self.read_blocks(blocks), tuple(self.classifier_calls)


def compare(image):
    probe = SimpleMovesProbe(image)
    digest = hashlib.sha256()
    totals = dict(opcodes=0, recognized_opcodes=0, move_operand_cases=0, graphs=0, original_records=0,
                  rewritten_records=0, repeated_passes=0, classifier_calls=0)
    registers = ((REGISTER, 13), (REGISTER, 98))
    for opcode in range(OPCODE_COUNT):
        name = probe.opcode_name(opcode)
        actual = probe.registers(opcode, registers)
        assert actual == simple_register_move(Instruction(name, 0, 0, registers)), (opcode, name, actual)
        if actual is not None:
            digest.update(json.dumps((name, actual)).encode())
        totals["recognized_opcodes"] += actual is not None
        totals["opcodes"] += 1
    for (name, opcode), source, target in product(MOVE_OPCODES.items(), (1, 12, 50, 387), (2, 12, 53, 385)):
        operands = () if name in ("LEAVE", "LEAVE64") else ((REGISTER, target), (REGISTER, source))
        actual = probe.registers(opcode, operands)
        assert actual == simple_register_move(Instruction(name, 0, 0, operands))
        digest.update(json.dumps(actual).encode())
        totals["move_operand_cases"] += 1

    shapes = (
        (((1, 1), (), ()), {0: 1}),
        (((1, 2), (2,), ()), {0: 2}),
        (((1, 2), (3,), (3,), ()), {0: 3}),
        (((1, 2), (6,), (3, 4), (6,), (6,), (), ()), {0: 6, 2: 6}),
        (((1, 5), (2,), (3,), (4,), (10,), (6,), (7,), (8,), (9,), (10,), ()), {0: 10}),
    )
    patterns = (
        (), ("MOV16rr", "LEAVE", "MOV32rr_REV", "MOV64rr"),
        ("NOOP", "MOV64rm", "MOV8rr", "MOV32rr", "JCC_1", "MOV64rr"),
        ("MOV64ri", "LEAVE64", "MOV16rr", "JMP_1", "MOV64rr"),
        ("NOOP", "MOV8rr", "MOV16rr", "MOV32rr", "MOV64rr"),
    )
    branch_ops = {"JCC_1", "JMP_1"}
    for (adjacency, postdom), reverse, endpoints, seed in product(shapes, (False, True), (False, True), range(10)):
        graph = {label: targets[::-1] if reverse else targets for label, targets in enumerate(adjacency)}
        exit_block = postdom[0]
        conditions = {label: (seed + 3 * label) % 16 for label in postdom}
        expected_region = build_nested_regions(0, graph, postdom, conditions, frozenset())
        probe.prepare_nested(graph, postdom, conditions, frozenset())
        actual_region = probe.nested()
        assert actual_region == expected_region and actual_region.admitted
        members = (0, *dict(actual_region.members)[0], exit_block)
        probe.prepare_ordering(0, exit_block, members, False)
        assert probe.synthesize()[0]
        blocks = {}
        for label in graph:
            rows = []
            for index, opcode in enumerate(patterns[(seed + label) % len(patterns)]):
                operands = registers
                if opcode in ("LEAVE", "LEAVE64", "NOOP"):
                    operands = ()
                elif opcode in branch_ops:
                    operands = ((SYMBOL, 0), (IMMEDIATE, 3)) if opcode == "JCC_1" else ((SYMBOL, 0),)
                elif opcode == "MOV64ri":
                    operands = ((REGISTER, 13), (IMMEDIATE, seed))
                elif opcode == "MOV64rm":
                    operands = ((REGISTER, 13), (REGISTER, 98), (IMMEDIATE, 1), (REGISTER, 0),
                                (IMMEDIATE, 16), (REGISTER, 0))
                rows.append(Instruction(opcode, index, 0x1000 + label * 16 + index, operands))
            blocks[label] = tuple(rows)
        before = probe.stage_blocks(blocks)
        initial_allocations = probe.allocations.copy()
        after, calls = probe.convert(blocks, exit_block, endpoints)
        visits = tuple(label for label in walk_region(0, exit_block, actual_region.links)
                       if endpoints or label not in (0, exit_block))
        active = set(visits)
        moved = set()
        new = set()
        converted = set()
        for label, rows in blocks.items():
            prefix = instruction_prefix(rows, branch_ops)
            assert tuple(row for _, row in before[label]) == prefix
            for index, ((old, row), (address, result)) in enumerate(zip(before[label], after[label], strict=True)):
                expected = simple_register_move(row) if label in active else None
                if expected is not None:
                    assert address != old and result == expected
                    moved.add(old)
                    new.add(address)
                    converted.add((label, index))
                else:
                    assert (address, result) == (old, row)
            start, = probe.get(block(label), "Q")
            assert tuple(Instruction(*probe.instruction(start + 32 * i)) for i in range(len(rows))) == rows
        predicted_calls, processed = [], set()
        for label in visits:
            predicted_calls.extend((label, i) for i in range(len(before[label]))
                                   if label not in processed or (label, i) not in converted)
            processed.add(label)
        assert calls == tuple(predicted_calls), (graph, endpoints, calls, predicted_calls)
        assert probe.allocations.keys() == (initial_allocations.keys() - moved) | new
        saved = probe.allocations.copy()
        repeated, next_calls = probe.convert(blocks, exit_block, endpoints)
        assert after == repeated and probe.allocations == saved
        assert next_calls == tuple(call for call in calls if call not in converted)
        digest.update(json.dumps(tuple(tuple(row for _, row in staged) for staged in after.values())).encode())
        totals["graphs"] += 1
        totals["original_records"] += sum(map(len, before.values()))
        totals["rewritten_records"] += len(new)
        totals["repeated_passes"] += 1
        totals["classifier_calls"] += len(calls) + len(next_calls)
        probe.classifier_calls = None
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
