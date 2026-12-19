"""Replay Intel's stack-slot collection after its native stack analysis."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.false_dependencies import (
    STACK_LOAD_WIDTHS, STACK_OPCODE_ADJUSTMENTS, STACK_STORE_WIDTHS, STACK_UNREACHABLE, StackReference,
    false_dependency_stack_offset, false_dependency_stack_reference,
)
from ibot.reference.x86_shortening import Instruction
from .audit_intel_false_dep_admission import EMPTY_KEY
from .audit_intel_false_dep_callee_admission import EXPRESSION
from .audit_intel_false_dep_stack_flow import BlockSpec, StackFlowProbe, instruction_pointer
from .audit_intel_false_dep_stack_offsets import STATE
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_method_pairing import RANGES as TREE_RANGES, put_address_tree
from .audit_intel_mispredict_conditional_lowering import RANGES as X86_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import VTABLE, map_ranges


COLLECT, CLASSIFY = 0x36F050, 0x3A0580
ANALYSIS, TREE = 0x5620000, 0x5620100
RANGES = {
    "collect_stack_references": (COLLECT, 0x36F596),
    "x86_stack_access": X86_RANGES["read_x86_stack_access"],
    "generic_x86_memory_width": X86_RANGES["x86_memory_access_width"],
    "find_stack_reference": (0x280240, 0x2802F7),
    "grow_stack_reference_map": (0x36EE50, 0x36F04D),
    "insert_stack_slot": TREE_RANGES["insert_mapping_node"],
}
TABLES = ((0x3A09A0, 0x3A0A97), (0x3A04F8, 0x3A0573), (0x1B708D0, 0x1B83E74), (0x1B83E80, 0x1BA4D1C))


class AccessFixture(NamedTuple):
    opcode: str
    operands: tuple[tuple[int, int], ...]
    memory: int | None = None
    stack_adjustment: int | None = 0


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert struct.unpack("<Q", read_rva(image, VTABLE + 0x510, 8))[0] == image.OPTIONAL_HEADER.ImageBase + CLASSIFY
    for site, mnemonic, operands in (
        (0x36F0B3, "call", "0x36e360"), (0x36F200, "je", "0x36f316"), (0x36F20B, "je", "0x36f316"),
        (0x36F2BF, "call", "qword ptr [rax + 0x510]"), (0x36F2F7, "jne", "0x36f53a"),
        (0x36F302, "je", "0x36f316"), (0x36F3B5, "add", "edx, dword ptr [rbp - 0x60]"),
        (0x36F46B, "call", "0x283ad0"), (0x36F4A6, "call", "0x280240"),
        (0x36F529, "movups", "xmmword ptr [rdx + 8], xmm6"), (0x36F532, "movups", "xmmword ptr [rdx + 0x18], xmm7"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, opcode_tables={hex(a): hashlib.sha256(read_rva(image, a, b - a)).hexdigest() for a, b in TABLES},
                synthetic_inputs=["decoded x86 CFGs", "empty stack slot containers", "runtime services"])


class StackReferenceProbe(StackFlowProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, TABLES, UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ANALYSIS, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(VTABLE + 0x510, "Q", CLASSIFY)

    def collect(self, graph, rows, limit):
        self.prepare_graph(graph, rows, None, limit)
        self.machine.mem_write(ANALYSIS, bytes(0x100))
        put_address_tree(self, TREE, ())
        self.put(ANALYSIS + 0x30, "Q", TREE)
        result = self.call(COLLECT, ((UC_X86_REG_RCX, ANALYSIS), (UC_X86_REG_RDX, STATE)), count=400_000) & 255
        assert result in (0, 1) and not self.locked
        offsets = self.read_offsets(ANALYSIS) if self.get(ANALYSIS, "Q")[0] else {}
        table, count, deleted, capacity = self.get(ANALYSIS + 0x18, "Q3I")
        assert deleted == 0
        references = {}
        for i in range(capacity):
            row = table + i * 40
            key, store, offset, width = self.get(row, "QIiI")
            if key == EMPTY_KEY:
                continue
            source_type, = self.get(row + 0x18, "I")
            assert store in (0, 1) and source_type in (0, 1)
            value, = self.get(row + 0x20, "q" if source_type else "H")
            references[key] = StackReference(offset, width, bool(store), bool(source_type), value)
        assert len(references) == count
        slots = self.read_slots()
        return bool(result), offsets, references, slots

    def read_slots(self):
        def in_order(node):
            if node != TREE:
                left, _, right = self.get(node, "3Q")
                yield from in_order(left)
                yield self.get(node + 0x1C, "2i")
                yield from in_order(right)

        root, = self.get(TREE + 8, "Q")
        slots = tuple(in_order(root))
        assert len(slots) == self.get(ANALYSIS + 0x38, "Q")[0]
        return slots


def compare(image):
    probe = StackReferenceProbe(image)
    names, _, _ = decode_aliases(image)
    digest = hashlib.sha256()
    totals = dict(cases=0, accepted=0, references=0, slots=0, duplicate_slots=0, immediate_stores=0, ignored_accesses=0)

    def reg(name):
        return REGISTER, names.index(name)

    rsp, rbp, rax, none = reg("RSP"), reg("RBP"), reg("RAX"), (REGISTER, 0)

    def address(base=rsp, displacement=(IMMEDIATE, -8), index=none, segment=none):
        return base, (IMMEDIATE, 1), index, displacement, segment

    first = AccessFixture("MOV64mr", (*address(), rax), 0)
    last = AccessFixture("MOV64rm", (rax, *address()), 1)
    fixtures = [
        AccessFixture("NOOP", ()), AccessFixture("PUSH64r", (rax,), stack_adjustment=-8),
        AccessFixture("PUSH64i8", ((IMMEDIATE, 19),), stack_adjustment=-8),
        AccessFixture("POP64r", (rax,), stack_adjustment=8), AccessFixture("POPF64", (), stack_adjustment=8),
        AccessFixture("MOV64rm", (rax, *address(rbp)), 1), AccessFixture("MOV64rm", (rax, *address(rax)), 1),
        AccessFixture("MOV64rm", (rax, *address(index=reg("RCX"))), 1),
        AccessFixture("MOV64rm", (rax, *address(segment=reg("FS"))), 1),
        AccessFixture("MOV64rm", (rax, *address(displacement=(SYMBOL, EXPRESSION))), 1),
        AccessFixture("MOV64mi32", (*address(), (IMMEDIATE, 21)), 0),
        AccessFixture("ADD64mr", (*address(), rax), 0),
        AccessFixture("LEA64r", (rax, *address()), 1),
        AccessFixture("LEA64r", (rsp, *address()), 1, -8),
        AccessFixture("MOV64rr", (rsp, rax), stack_adjustment=None),
        AccessFixture("CALL64m", address(), None),
    ]
    operands_for = {1: reg("AL"), 2: reg("AX"), 4: reg("EAX"), 8: rax, 16: reg("XMM1")}
    for opcode, width in STACK_LOAD_WIDTHS.items():
        operands = (reg("XMM1"), reg("XMM2")) if opcode.startswith("VCVT") else (operands_for[width],)
        fixtures.append(AccessFixture(opcode, (*operands, *address()), len(operands)))
    for opcode, width in STACK_STORE_WIDTHS.items():
        operand = (IMMEDIATE, -11) if opcode.endswith("mi") else operands_for[width]
        fixtures.append(AccessFixture(opcode, (*address(), operand), 0))

    for fixture, start, annotated, limit in product(fixtures, (0, -32, 40), (False, True), (0, 65_536)):
        root = (AccessFixture("ADD64ri8", (rsp, rsp, (IMMEDIATE, start)), stack_adjustment=start), first, fixture, last)
        names_in_block = tuple(str(i) for i in range(len(root)))
        rows = {}
        for key, item in zip(names_in_block, root, strict=True):
            operands = item.operands + (((MARKER, 0), (IMMEDIATE, 5)) if annotated else ())
            rows[key] = (item.opcode, operands)
        graph = (BlockSpec(names_in_block),)
        references, offsets = {}, {}
        incoming, accepted = 0, bool(limit)
        if limit:
            for index, item in enumerate(root):
                pointer = instruction_pointer(0, index)
                offsets[pointer] = incoming
                incoming = false_dependency_stack_offset(incoming, item.stack_adjustment)
            for index, (item, fields) in enumerate(zip(root, rows.values(), strict=True)):
                opcode, operands = fields
                pointer = instruction_pointer(0, index)
                row = Instruction(opcode, 0, 0, operands)
                accepted, reference = false_dependency_stack_reference(row, offsets[pointer], rsp[1], item.memory)
                if not accepted:
                    break
                if reference is not None:
                    references[pointer] = reference
        slots = tuple(sorted({(ref.offset, ref.width) for ref in references.values()}))
        actual = probe.collect(graph, rows, limit)
        assert actual == (accepted, offsets, references, slots), (fixture, start, annotated, limit, actual, accepted, offsets, references, slots)
        totals["cases"] += 1
        totals["accepted"] += accepted
        totals["references"] += len(references)
        totals["slots"] += len(slots)
        totals["duplicate_slots"] += len(references) - len(slots)
        totals["immediate_stores"] += sum(ref.immediate for ref in references.values())
        totals["ignored_accesses"] += accepted and instruction_pointer(0, 2) not in references
        digest.update(json.dumps((fixture, start, annotated, limit, accepted, sorted(references.items()), slots)).encode())

    graph = (BlockSpec(("nop",)), BlockSpec(("nop",)))
    ok, offsets, references, slots = probe.collect(graph, {"nop": ("NOOP", ())}, 65_536)
    assert (ok, offsets, references, slots) == (False, {instruction_pointer(0, 0): 0, instruction_pointer(1, 0): STACK_UNREACHABLE}, {}, ())
    digest.update(json.dumps((ok, sorted(offsets.items()), slots)).encode())
    return dict(**totals, unreachable_cases=1, result_sha256=digest.hexdigest())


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
