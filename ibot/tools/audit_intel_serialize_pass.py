"""Replay the original static-translation pass that replaces MFENCE."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import random
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R12, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_index_fetch import IndexFetchProbe, RANGES as VECTOR_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_prefetch import RANGES as STREAM_RANGES, SUMMARY_TABLE
from .audit_intel_relocation_serialization import vtable_class
from .audit_intel_split_function_order import COOKIE, RANGES as ORDER_RANGES
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import BUILDER, OPCODE_COUNT, VTABLE, map_ranges


RUN, PASS_TABLE = 0x397930, 0x1EC8418
IS_FENCE, BUILD_SERIALIZE, REPLACE = 0x39E230, 0x3AE4C0, 0x397BC4
SUMMARY, FORMAT = 0x1F42DA0, 0x1FAB440
PREFIX = b"IBOT-INFO: AngelFireSerialize"
RANGES = {
    "static_translation_dispatch": (0x177236, 0x17728B),
    "collect_sort_and_replace_fences": (RUN, 0x397D0E),
    "append_candidate": (0x34BE90, 0x34BFE5),
    "sort_candidates_by_unsigned_count": (0x397D30, 0x398048),
    "partition_candidates": (0x398050, 0x3982C9),
    "insert_into_sort_heap": (0x3982D0, 0x3983CA),
    "sort_trial_pivots": (0x3983D0, 0x398444),
    "is_mfence": (IS_FENCE, 0x39E23A),
    "build_serialize": (BUILD_SERIALIZE, 0x3AE4CE),
    "append_summary": STREAM_RANGES["append_prefetch_summary"],
    "check_stack_cookie": ORDER_RANGES["check_stack_cookie"],
    **{name: VECTOR_RANGES[name] for name in ("update_instruction_count", "move_remaining_instructions",
                                              "insert_instruction")},
}
FORMS = {"F": "MFENCE", "L": "LFENCE", "S": "SFENCE", "R": "SERIALIZE", "N": "NOOP", "C": "CFI_INSTRUCTION"}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert vtable_class(image, PASS_TABLE) == ".?AVAngelFireSerialize@bolt@llvm@@"
    assert rip_target(instructions[0x177236], 1) == OPTIONS_GLOBAL
    assert rip_target(instructions[0x177266], 1) == PASS_TABLE
    original_base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, entry in ((PASS_TABLE, 0x20, RUN), (VTABLE, 0x3E8, IS_FENCE),
                               (VTABLE, 0x80, BUILD_SERIALIZE), (SUMMARY_TABLE, 8, 0x28FE70)):
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (original_base + entry,)
    for site, mnemonic, operands in (
        (0x177244, "cmp", "byte ptr [rcx + 0x30], 0"), (0x177286, "call", "0x397930"),
        (0x3979EF, "mov", "rax, qword ptr [r12 + 0x1a8]"), (0x397A97, "call", "0x397d30"),
        (0x397AA0, "mov", "ecx, 5"), (0x397AB0, "cmova", "rax, rcx"),
        (REPLACE, "inc", "dword ptr [r15 + 0x10]"), (0x397C5C, "jmp", "0x397b47"),
        (IS_FENCE, "cmp", "dword ptr [rdx], 0x8ea"), (0x3AE4C7, "mov", "dword ptr [rdx], 0x103d"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["original-address function tree, counts and decoded x86 rows",
                                         "runtime allocation, byte copying and summary formatting"])


class SerializePassProbe(IndexFetchProbe):
    heap_size = 0x40000
    max_allocation_size = 0x20000

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (0x28FE70, 0x28FE71)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((SUMMARY, SUMMARY + 30), (FORMAT, FORMAT + 35), (COOKIE, COOKIE + 8),
                                        (SUMMARY_TABLE, SUMMARY_TABLE + 16)), UC_PROT_READ, reuse_pages=True)
        self.put(VTABLE + 0x3E8, "Q", IS_FENCE)
        self.put(VTABLE + 0x80, "Q", BUILD_SERIALIZE)
        self.put(SUMMARY_TABLE + 8, "Q", 0x28FE70)
        self.machine.mem_write(0x28FE70, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.summary, begin=0x28FE70, end=0x28FE70)
        self.machine.hook_add(UC_HOOK_CODE, self.replacement, begin=REPLACE, end=REPLACE)
        self.opcodes = {name: opcode for opcode in range(OPCODE_COUNT)
                        if (name := self.opcode_name(opcode)) in FORMS.values()}
        assert self.opcodes["MFENCE"] == 0x8EA and self.opcodes["SERIALIZE"] == 0x103D

    def summary(self, uc, address, size, data):
        row, output, capacity = (uc.reg_read(register) for register in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        fmt, count = self.get(row + 8, "QI")
        assert fmt == FORMAT and self.image.get_string_at_rva(fmt) == b" modified %zu Functions for mfence.\n"
        message = f" modified {count} Functions for mfence.\n".encode("ascii")
        assert len(message) < capacity
        uc.mem_write(output, message + b"\0")
        uc.reg_write(UC_X86_REG_RAX, len(message))

    def replacement(self, uc, address, size, data):
        self.replaced.append(self.owners[uc.reg_read(UC_X86_REG_R12)])

    def write_block(self, function, rows, spare):
        block = self.reserve(0xC0)
        capacity = len(rows) + spare
        code = self.reserve(32 * capacity + 16) if capacity else 0
        self.put(block, "3Q", code, code + 32 * len(rows), code + 32 * capacity)
        self.put(block + 0x68, "Q", function)
        self.put(block + 0xA8, "I", sum(row.opcode == "CFI_INSTRUCTION" for row in rows))
        for i, row in enumerate(rows):
            address = code + 32 * i
            operands = self.reserve(16 * len(row.operands)) if row.operands else address + 32
            self.put_instruction(address, operands, self.opcodes[row.opcode], row.flags, row.location, row.operands)
        return block

    def run(self, functions, spare, initial):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.owners, self.replaced = {}, []
        context, state, result, stream, text = (self.reserve(size) for size in (0x480, 0x18, 8, 0x40, 0x800))
        self.put(context + 0x3E8, "Q", BUILDER)
        self.put(context + 0x410, "Q", stream)
        self.put(stream + 0x10, "3Q", text, text + 0x800, text)
        self.put(state + 0x10, "I", initial)
        self.put(result, "Q", 1)
        header = self.reserve(0x500 * (1 + len(functions)))
        nodes = put_address_tree(self, header, ((address, 0) for address, _, _ in functions), stride=0x500)
        self.put(context + 0xB0, "2Q", header, len(functions))
        requested = {}
        for address, count, blocks in functions:
            function = nodes[address]
            self.put(function + 0xA0, "Q", context)
            self.put(function + 0x1A8, "Q", count)
            code_blocks = tuple(self.write_block(function, rows, spare) for rows in blocks)
            requested[address] = code_blocks
            self.owners.update((block, address) for block in code_blocks)
            vector = self.reserve(8 * len(code_blocks)) if code_blocks else 0
            if code_blocks:
                self.put(vector, f"{len(code_blocks)}Q", *code_blocks)
            self.put(function + 0x3E0, "Q2I", vector, len(code_blocks), len(code_blocks))
        allocations = self.allocations.copy()
        returned = self.call(RUN, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, result), (UC_X86_REG_R8, context)),
                             count=600_000)
        assert returned == result and self.get(result, "Q") == (0,)
        assert self.allocations == allocations
        actual = {}
        for address, code in requested.items():
            blocks = []
            for block in code:
                start, end, limit = self.get(block, "3Q")
                assert start <= end <= limit
                rows = tuple(Instruction(*self.instruction(at)) for at in range(start, end, 32))
                assert self.get(block + 0xA8, "I") == (sum(row.opcode == "CFI_INSTRUCTION" for row in rows),)
                blocks.append(rows)
            actual[address] = tuple(blocks)
        count, = self.get(state + 0x10, "I")
        end, = self.get(stream + 0x20, "Q")
        assert bytes(self.machine.mem_read(text, end - text)) == PREFIX + f" modified {count} Functions for mfence.\n".encode()
        return actual, count, tuple(self.replaced)


def rows(pattern, start):
    return tuple(Instruction(FORMS[token], 0x40 + i, start + 3 * i,
                             ((IMMEDIATE, i),) if token == "C" else ()) for i, token in enumerate(pattern))


def compare(image):
    probe, encoder = SerializePassProbe(image), EmissionProbe(image)
    encoded = {}
    for opcode, expected in (("MFENCE", "0faef0"), ("SERIALIZE", "0f01e8")):
        encoder.set_instruction(probe.opcodes[opcode], ())
        code, fixup = encoder.encode()
        assert fixup is None and code.hex() == expected
        encoded[opcode] = code.hex()

    rng = random.Random(RUN)
    fixtures = [(), ((10, ()),), ((0, ("NCLSR", "")),), ((UNKNOWN_COUNT, ("CF", "FF")),)]
    fixtures.append(tuple((count, ("NC", "LFCR", "FF")) for count in (10, UNKNOWN_COUNT, 0, 7, 7, 1, 7, 2, 3)))
    for size in (5, 6, 16, 32, 33, 48, 53):
        counts = rng.sample(range(1, 3000), size)
        fixtures.append(tuple((count, ("", "NCSR", "FLFC") if i % 3 else ("NLCS", "RFFC"))
                              for i, count in enumerate(counts)))
    digest = hashlib.sha256()
    totals = dict(runs=0, functions=0, candidates=0, rewrites=0, retained_fences=0, large_candidate_sorts=0)
    for fixture, spare, initial in product(fixtures, (0, 3), (0, 0xFFFFFFFE)):
        functions = []
        for i, (count, blocks) in enumerate(fixture, start=1):
            address = 0x1000 * i
            functions.append((address, count, tuple(rows(pattern, address + 0x40 * j)
                                                    for j, pattern in enumerate(blocks))))
        originals = {address: blocks for address, _, blocks in functions}
        candidates = sorted((count, address) for address, count, blocks in functions
                            if any(row.opcode == "MFENCE" for block in blocks for row in block))
        selected = tuple(address for _, address in candidates[:5])
        actual, count, touched = probe.run(tuple(reversed(functions)), spare, initial)
        assert touched == selected and count == (initial + len(selected)) & 0xFFFFFFFF
        for address in selected:
            blocks = originals[address]
            b, i = next((b, i) for b, block in enumerate(blocks)
                        for i, row in enumerate(block) if row.opcode == "MFENCE")
            block = blocks[b]
            changed = (*block[:i], Instruction("SERIALIZE", 0, 0, ()), *block[i + 1:])
            originals[address] = (*blocks[:b], changed, *blocks[b + 1:])
        assert actual == originals
        totals["runs"] += 1
        totals["functions"] += len(functions)
        totals["candidates"] += len(candidates)
        totals["rewrites"] += len(selected)
        totals["retained_fences"] += sum(row.opcode == "MFENCE" for blocks in actual.values()
                                         for block in blocks for row in block)
        totals["large_candidate_sorts"] += len(candidates) > 32
        digest.update(struct.pack(f"<2I{len(selected)}Q", count, len(selected), *selected))
    return dict(**totals, encodings=encoded, decision_sha256=digest.hexdigest())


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
