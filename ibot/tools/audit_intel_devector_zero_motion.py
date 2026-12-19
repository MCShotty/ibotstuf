"""Replay Intel's zero-definition motion through native CFG edits and branch encoding."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.devectorization import (
    DEFAULT_BLOCK_THRESHOLD, ZERO_MOVES, ZERO_XORS, deferred_zero_indices, one_sided_branch_index, zero_definition,
)
from ibot.reference.x86_shortening import Instruction
from .audit_intel_devector_branch_gate import GATE, METHODS as GATE_METHODS, REPLAY_RANGES, THRESHOLD
from .audit_intel_icp_aggressive_index import REGISTER_DATA, REGISTER_DESCS, SUPER_REGISTERS
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_icp_source_rewrite import RANGES as STORAGE_RANGES
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone_worker import Row
from .audit_intel_ntstore_loop import RANGES as CFG_RANGES, NtStoreLoopProbe, encode_graph
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_revector_scalar_path import RANGES as ALIAS_RANGES
from .audit_intel_vector_pairs import REGISTER_INFO
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import BUILDER, INST, OPCODE_COUNT, VTABLE, map_ranges


MOVE_ZEROS, ZERO_CLASSIFIER, MOVE_ROW = 0x392E10, 0x39D400, 0x392F4D
RANGES = {
    "move_zero_definitions_to_successors": (MOVE_ZEROS, 0x3930E2),
    "classify_zero_definition": (ZERO_CLASSIFIER, 0x39D4C3),
    "create_and_adopt_cold_definition_block": (0x3930F0, 0x39340A),
    "allocate_replacement_instructions": (0x394770, 0x394883),
    "replace_instruction_range_storage": STORAGE_RANGES["replace_instruction_range_storage"],
    "copy_grown_block_vector": CFG_RANGES["copy_grown_block_vector"],
    "register_units_overlap": ALIAS_RANGES["register_units_overlap"],
    "call_zero_motion_after_branch_gate": (0x3915DE, 0x39161B),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    target, = struct.unpack("<Q", read_rva(image, VTABLE + 0x280, 8))
    assert target == image.OPTIONAL_HEADER.ImageBase + ZERO_CLASSIFIER
    for site, mnemonic, operands in (
        (0x391612, "call", "0x392e10"), (0x392E7D, "call", "qword ptr [rax + 0x280]"),
        (0x392ED5, "call", "0x784eb0"), (0x392F6A, "call", "0x2af220"), (0x392FDE, "cmp", "qword ptr [rax], 0"),
        (0x392FFC, "call", "0x3930f0"), (0x39303F, "call", "0x2c4800"), (0x393050, "call", "0x2c4710"),
        (0x393095, "call", "0x11a7d0"), (0x3930B5, "call", "0x2a71b0"),
        (0x39D441, "mov", "word ptr [r8], cx"), (0x39D4B4, "mov", "word ptr [r8], dx"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, zero_definition_slot=0x280,
                fixtures=["decoded two-way conditional CFG and successor profiles", "assembler symbols and register metadata",
                          "runtime allocation, uncontended locks, and supplied image offsets"])


class ZeroMotionProbe(NtStoreLoopProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *REPLAY_RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, REGISTER_DATA, UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(REGISTER_INFO, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(THRESHOLD & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(REGISTER_INFO, "Q", REGISTER_DESCS)
        self.put(REGISTER_INFO + 0x30, "Q", SUPER_REGISTERS)
        self.put(THRESHOLD, "I", DEFAULT_BLOCK_THRESHOLD)
        for table, slot, method in (*GATE_METHODS, (VTABLE, 0x280, ZERO_CLASSIFIER)):
            self.put(table + slot, "Q", method)
        self.machine.hook_add(UC_HOOK_CODE, self.note_move, begin=MOVE_ROW, end=MOVE_ROW)
        _, self.aliases, _ = decode_aliases(image)

    def reg(self, name):
        return REGISTER, self.registers.index(name)

    def note_move(self, uc, address, size, data):
        _, _, location, _ = self.instruction(uc.reg_read(UC_X86_REG_RDI))
        self.moved.append(location)

    def classify(self):
        self.heap_cursor, self.allocations = self.heap_base, {}
        result, storage = self.reserve(16), self.reserve(48)
        dest, lhs, rhs = map(self.reg, ("RAX", "RCX", "RBX"))
        counts = Counter()
        for opcode, index in self.opcodes.items():
            for variant in (0, 1):
                operands = (dest, (IMMEDIATE, variant)) if opcode in ZERO_MOVES else (dest, lhs, rhs if variant else lhs)
                self.put_instruction(INST, storage, index, 0, 0x4100, operands)
                self.put(result, "H", 0)
                matched = self.call(ZERO_CLASSIFIER, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, INST),
                                                       (UC_X86_REG_R8, result))) & 0xFF
                register, = self.get(result, "H")
                assert (matched, register) == zero_definition(opcode, operands), (opcode, variant)
                counts.update(calls=1, matched=matched)
        assert len(self.opcodes) == OPCODE_COUNT and counts["matched"] == len(ZERO_MOVES | ZERO_XORS)
        return dict(counts)

    def motion(self, rows, block_count, edge_counts, spare):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.locked, self.new_labels, self.moved = False, [], []
        self.context, self.mc_context, self.function = (self.reserve(n) for n in (0x480, 0x800, 0x500))
        expressions, asm_info, subtarget, tables = (self.reserve(n) for n in (0x600, 0x40, 0x40, 0x40))
        self.put(self.context + 0x360, "Q", self.mc_context)
        self.put(self.context + 0x380, "Q", subtarget)
        self.put(self.context + 0x3E8, "2Q", BUILDER, REGISTER_INFO)
        self.put(self.mc_context + 0xB8, "Q", asm_info)
        self.put(self.mc_context + 0xE8, "2Q", expressions, expressions + 0x600)
        put_address_tree(self, tables, ())
        self.put(self.function + 0x3A8, "Q", tables)
        labels = tuple(self.reserve(0x28) for _ in range(3))
        source, fallthrough, taken = self.setup_function(self.function, labels, block_count, 1.0)
        self.put(source + 0x98, "Q", block_count)
        self.put(fallthrough + 0x98, "Q", edge_counts[0])
        self.put(taken + 0x98, "Q", edge_counts[1])
        branch = Row("JCC_1", 0x4080, ((SYMBOL, self.expression_for(labels[2])), (IMMEDIATE, 5)))
        self.write_block_code(source, (*rows, branch), spare)
        self.write_block_code(fallthrough, (Row("RET64", 0x5000),), spare)
        self.write_block_code(taken, (Row("RET64", 0x5100),), spare)
        self.add_edge(source, taken, edge_counts[1], 5)
        self.add_edge(source, fallthrough, edge_counts[0], 3)
        admitted = self.call(GATE, ((UC_X86_REG_RCX, source), (UC_X86_REG_RDX, self.context))) & 0xFF
        expected = one_sided_branch_index(block_count, [False] * len(rows) + [True], edge_counts)
        assert admitted == (expected is not None)
        if admitted:
            self.call(MOVE_ZEROS, ((UC_X86_REG_RCX, source), (UC_X86_REG_RDX, self.function), (UC_X86_REG_R8, self.context)),
                      count=220_000)
        final = self.pointer_vector(self.function + 0x3E0)
        assert self.pointer_vector(self.function + 0x410) == final and not self.locked
        assert len(self.new_labels) == len(final) - 3
        return self.describe_graph(final, ()), bool(admitted)


def expected_graph(rows, block_count, edges, moved):
    body = tuple(row for i, row in enumerate(rows) if i not in moved)
    transfers = tuple(rows[i] for i in moved)
    fallthrough = (Row("RET64", 0x5000),)
    taken = (Row("RET64", 0x5100),)
    branch = Row("JCC_1", 0x4080, ((SYMBOL, 2), (IMMEDIATE, 5)))
    if not moved:
        return (
            (block_count, (*rows, branch), ((2, edges[1], 5), (1, edges[0], 3)), ()),
            (edges[0], fallthrough, (), (0,)),
            (edges[1], taken, (), (0,)),
        )
    if edges[0]:
        branch = branch._replace(operands=((SYMBOL, 3), (IMMEDIATE, 5)))
        return (
            (block_count, (*body, branch), ((3, 0, 0), (1, edges[0], 3)), ()),
            (edges[0], (*reversed(transfers), *fallthrough), (), (0,)),
            (0, taken, (), (3,)),
            (0, (*transfers, Row("JMP_1", 0, ((SYMBOL, 2),))), ((2, 0, 0),), (0,)),
        )
    return (
        (block_count, (*body, branch, Row("JMP_1", 0, ((SYMBOL, 3),))), ((2, edges[1], 5), (3, 0, 0)), ()),
        (0, fallthrough, (), (3,)),
        (edges[1], (*reversed(transfers), *taken), (), (0,)),
        (0, (*transfers, Row("JMP_1", 0, ((SYMBOL, 1),))), ((1, 0, 0),), (0,)),
    )


def compare(image):
    probe = ZeroMotionProbe(image)
    encoder = EmissionProbe(image)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    catalogue = probe.classify()
    a, b, c, eax, y0, y1, y2, x2 = map(probe.reg, ("RAX", "RBX", "RCX", "EAX", "YMM0", "YMM1", "YMM2", "XMM2"))
    zero = IMMEDIATE, 0
    one = Row("MOV64ri32", 0x4000, (a, zero))
    two = Row("MOV64ri32", 0x4010, (b, zero))
    read_rax = Row("MOV64rr", 0x4020, (b, a))
    vector = Row("VXORPSYrr", 0x4030, (y0, y2, y2))
    comparison = Row("CMP64ri8", 0x4070, (c, (IMMEDIATE, 9)))
    cases = {
        "no_definition": (), "zero_move": (one,), "two_zero_moves": (one, two),
        "nonzero_move": (one._replace(operands=(a, (IMMEDIATE, 1))),),
        "exact_register_use": (one, read_rax),
        "wider_alias_use": (one._replace(opcode="MOV32ri", operands=(eax, zero)), read_rax),
        "independent_zero_then_protected": (one, two, read_rax),
        "scalar_tied_sources": (Row("XOR32rr", 0x4030, (eax, eax, eax)),),
        "scalar_other_width": (Row("XOR64rr", 0x4030, (a, a, a)),),
        "vector_zero": (vector,), "vector_distinct_sources": (vector._replace(operands=(y0, y1, y2)),),
        "vector_destination_read": (vector, Row("VADDPSYrr", 0x4040, (y1, y0, y1))),
        "vector_source_alias_read": (vector, Row("VADDPSrr", 0x4040, (x2, x2, x2))),
    }
    counts = (9_999, DEFAULT_BLOCK_THRESHOLD, UNKNOWN_COUNT)
    profiles = ((40, 0), (0, 40), (UNKNOWN_COUNT, 0), (0, 0), (40, 40))
    totals, witnesses = Counter(), {}
    for (name, data), count, edges, spare in product(cases.items(), counts, profiles, (0, 4)):
        rows = (*data, comparison)
        actual, admitted = probe.motion(rows, count, edges, spare)
        instructions = tuple(Instruction(row.opcode, row.flags, row.location, row.operands) for row in rows)
        moved = deferred_zero_indices(instructions, probe.aliases) if admitted else ()
        assert actual == expected_graph(rows, count, edges, moved), (name, count, edges, spare, actual)
        assert probe.moved == [rows[i].location for i in moved]
        layout, decoded, encoded = encode_graph(actual, encoder, decoder, probe.opcodes)
        fixed = sum(1 for block in actual for row in block[1] if row.opcode in ("JCC_1", "JMP_1"))
        totals.update(cases=1, admitted=admitted, cold_blocks_created=bool(moved),
                      definitions_moved=len(moved), branch_fixups=fixed)
        if count == DEFAULT_BLOCK_THRESHOLD and edges == profiles[0] and spare == 0:
            witnesses[name] = dict(
                moved_locations=probe.moved, offsets=layout, bytes=[code.hex() for code in encoded],
                opcodes=[[instruction.mnemonic for instruction in block] for block in decoded],
                edges=[block[2] for block in actual],
            )
    return dict(catalogue=catalogue, mnemonics=sorted(ZERO_MOVES | ZERO_XORS), totals=dict(totals), samples=witnesses)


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
