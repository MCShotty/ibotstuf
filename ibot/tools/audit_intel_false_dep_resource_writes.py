"""Replay Intel's dependency state updates for register writes, stack stores and calls."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9

from ibot.reference.false_dependencies import StackReference, false_dependency_resource_writes, false_dependency_resources
from ibot.reference.x86_shortening import Instruction
from .audit_intel_false_dep_admission import EMPTY_KEY
from .audit_intel_false_dep_callee_admission import EMPTY_PAIR
from .audit_intel_false_dep_recovery import superregisters
from .audit_intel_false_dep_register_reads import CONTEXT, INPUT, OPERANDS
from .audit_intel_false_dep_resource_seeds import OUTPUT as SOURCE, ResourceSeedProbe
from .audit_intel_false_dep_stack_flow import RANGES as FLOW_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import VTABLE, map_ranges


TRANSFER, VZEROUPPER = 0x373480, 0x39E530
ARENA = 0x5660000
ANALYSIS, STATE, REGION, BLOCK, FUNCTION, POSITION, STACK_ANALYSIS, OUTPUT, CALL_MAP, REFERENCES = (
    ARENA + offset for offset in (0, 0x100, 0x200, 0x300, 0x400, 0x480, 0x500, 0x600, 0x700, 0x800)
)
PREVIOUS = (BLOCK, INPUT - 32)
CURRENT = (BLOCK, INPUT)
RANGES = {
    "update_dependency_definitions": (TRANSFER, 0x373A4A),
    "is_vzeroupper": (VZEROUPPER, 0x39E53A),
    "move_dependency_state": (0x370320, 0x3703B3),
    "destroy_dependency_state": (0x370040, 0x37009D),
    "destroy_register_resources": (0x36F7F0, 0x36F88B),
    "destroy_stack_resources": (0x36FC90, 0x36FD09),
    "clear_dependency_links": (0x36AED0, 0x36AFE3),
    "begin_normalized_set": (0x36ADB0, 0x36AE1D),
    "get_stack_dependency_entry": (0x36FC20, 0x36FC8C),
    "lookup_admitted_call": FLOW_RANGES["find_outgoing_offset"],
}


class WriteFixture(NamedTuple):
    opcode: str
    operands: tuple[tuple[int, int], ...] = ()
    writes: tuple[int, ...] = ()
    call: bool = False
    memory: bool = False


def observe(path, image, probe):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert struct.unpack("<Q", read_rva(image, VTABLE + 0x480, 8))[0] == image.OPTIONAL_HEADER.ImageBase + VZEROUPPER
    assert probe.opcode_name(instructions[VZEROUPPER].operands[1].imm) == "VZEROUPPER"
    for site, mnemonic, operands in (
        (0x3734E6, "call", "qword ptr [rax + 0xe0]"), (0x37350F, "call", "0x2b4bd0"),
        (0x373517, "jne", "0x37359e"), (0x373568, "movups", "xmmword ptr [rbx + 8], xmm0"),
        (0x373694, "call", "qword ptr [rax + 0x480]"), (0x373712, "call", "qword ptr [rax + 0x680]"),
        (0x373742, "call", "0x36c330"), (0x37380F, "movups", "xmmword ptr [rsi + 8], xmm0"),
        (0x3738D6, "cmp", "dword ptr [r8 + 8], 1"), (0x3738EA, "call", "0x36fc20"),
        (0x3738FA, "movups", "xmmword ptr [rbx + 8], xmm0"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, synthetic_inputs=["native resource seeds and prior dependency links", "decoded instructions",
                                                 "stack access and admitted call records", "runtime allocation and byte fill"])


class ResourceWriteProbe(ResourceSeedProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (EMPTY_PAIR,), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(ARENA, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(VTABLE + 0x480, "Q", VZEROUPPER)
        self.put(ANALYSIS + 8, "Q", STATE)
        self.put(ANALYSIS + 0x78, "Q", STACK_ANALYSIS)
        self.put(STATE, "Q", REGION)
        self.put(REGION + 0x20, "Q", REGION + 0x80)
        self.put(REGION + 0x80, "Q", BLOCK)
        self.put(BLOCK + 0x68, "Q", FUNCTION)
        self.put(FUNCTION + 0xA0, "Q", CONTEXT)
        self.put(POSITION, "2Q", *CURRENT)

    def resources(self, state, *, stack):
        table, count, deleted, capacity = self.get(state + (0x20 if stack else 8), "Q3I")
        empty = 0x7FFFFFFF if stack else 0xFFFF
        assert deleted == 0
        result = {}
        for index in range(capacity):
            row = table + index * 72
            key, = self.get(row, "i" if stack else "H")
            if key != empty:
                result[key] = row
        assert len(result) == count
        return result

    def set_history(self, rows, nested):
        extra = {-8, self.names.index("ZMM1")}
        for key, row in rows.items():
            self.put(row + 8, "2Q", *PREVIOUS)
            if nested and (key % 3 == 0 or key in extra):
                for index, offset in enumerate((0x18, 0x30)):
                    table = self.reserve(64)
                    self.put(row + offset, "Q3I", table, 1, 0, 4)
                    for i in range(4):
                        self.put(table + i * 16, "2Q", EMPTY_KEY, EMPTY_KEY)
                    self.put(table + 16 * index, "2Q", BLOCK, INPUT - (index + 2) * 32)

    def snapshot(self, rows):
        result = {}
        for key, row in rows.items():
            links = []
            for offset in (0x18, 0x30):
                table, count, deleted, capacity = self.get(row + offset, "Q3I")
                pairs = tuple(pair for i in range(capacity) if (pair := self.get(table + i * 16, "2Q"))[0] != EMPTY_KEY)
                assert len(pairs) == count and deleted == 0
                links.append(pairs)
            result[key] = (self.get(row + 8, "2Q"), *links)
        return result

    def transfer(self, row, slots, access, admitted, nested):
        self.initialize(slots)
        self.put_instruction(INPUT, OPERANDS, self.opcodes[row.opcode], row.flags, row.location, row.operands)
        inputs = tuple(self.resources(SOURCE, stack=stack) for stack in (False, True))
        for resources in inputs:
            self.set_history(resources, nested)
        before = tuple(self.snapshot(resources) for resources in inputs)
        self.put(STATE + 0x50, "Q3I", CALL_MAP if admitted else 0, int(admitted), 0, int(admitted))
        if admitted:
            self.put(CALL_MAP, "2Q", INPUT, FUNCTION)
        self.put(STACK_ANALYSIS + 0x18, "Q3I", REFERENCES if access else 0, int(access is not None), 0, int(access is not None))
        if access:
            offset, width, store, immediate, value = access
            self.put(REFERENCES, "QIiI4xI4xq", INPUT, store, offset, width, immediate, value)
        self.machine.mem_write(OUTPUT, bytes(0x38))
        result = self.call(TRANSFER, ((UC_X86_REG_RCX, ANALYSIS), (UC_X86_REG_RDX, OUTPUT),
                                      (UC_X86_REG_R8, SOURCE), (UC_X86_REG_R9, POSITION)), count=150_000)
        assert result == OUTPUT and self.instruction(INPUT) == row
        actual = tuple(self.resources(OUTPUT, stack=stack) for stack in (False, True))
        assert actual == inputs and self.get(SOURCE + 8, "Q3I4xQ3I") == (0,) * 8
        return before, tuple(self.snapshot(resources) for resources in actual)


def compare(image, probe):
    names, aliases, _ = decode_aliases(image)
    parents = superregisters(image)
    totals = dict(cases=0, register_updates=0, stack_updates=0, preserved_resources=0, cleared_link_sets=0, admitted_calls=0)
    digest = hashlib.sha256()

    def reg(name):
        return REGISTER, names.index(name)

    al, dl, eax, rax, rsp, rdx, x1, x2, x16 = map(reg, ("AL", "DL", "EAX", "RAX", "RSP", "RDX", "XMM1", "XMM2", "XMM16"))
    no_register, flags = (REGISTER, 0), names.index("EFLAGS")
    memory = (rsp, (IMMEDIATE, 1), no_register, (IMMEDIATE, -8), no_register)
    modes = (
        WriteFixture("NOOP"), WriteFixture("VZEROUPPER"), WriteFixture("MOV8rr", (al, dl), (al[1],)),
        WriteFixture("MOV64rr", (rdx, rax), (rdx[1],)), WriteFixture("MOV64rr", (rsp, rax), (rsp[1],)),
        WriteFixture("ADD64rr", (rax, rax, rdx), (rax[1], flags)),
        WriteFixture("VCVTSI2SSrr", (x1, x2, eax), (x1[1],)),
        WriteFixture("VMOVUPSZ128rr", (x16, x1), (x16[1],)),
        WriteFixture("MOV64rm", (rax, *memory), (rax[1],), memory=True),
        WriteFixture("MOV64mr", (*memory, rax), memory=True),
        WriteFixture("MOV32mi", (*memory, (IMMEDIATE, -11)), memory=True),
        WriteFixture("CALL64pcrel32", ((SYMBOL, ARENA + 0xD00),), call=True),
        WriteFixture("CALL64r", (rax,), call=True),
    )
    slots = ((-24, 4), (-12, 4), (-8, 8), (-8, 4), (0, 8), (16, 8))
    tracked, stack_keys = false_dependency_resources(names, aliases, slots)
    for fixture, annotated, nested in product(modes, (False, True), (False, True)):
        operands = fixture.operands + (((MARKER, 0), (IMMEDIATE, 5)) if annotated else ())
        row = Instruction(fixture.opcode, 0x21, ARENA + 0xE00, operands)
        writes = {parents[alias] for defined in fixture.writes for alias in aliases[defined] if alias}
        accesses = (None,)
        if fixture.memory:
            is_load = fixture.opcode == "MOV64rm"
            is_imm = fixture.opcode == "MOV32mi"
            accesses += (StackReference(-8, 4 if is_imm else 8, not is_load, is_imm, -11 if is_imm else rax[1]),)
        call_states = (False, True) if fixture.opcode == "CALL64pcrel32" else (False,)
        for admitted, access in product(call_states, accesses):
            before, actual = probe.transfer(row, slots, access, admitted, nested)
            changed = false_dependency_resource_writes(row.opcode, tracked, writes, access,
                                                       admitted_call=admitted if fixture.call else None)
            expected = tuple({key: ((CURRENT, (), ()) if key in updated else previous)
                              for key, previous in values.items()} for values, updated in zip(before, changed, strict=True))
            assert actual == expected, (fixture.opcode, access, admitted, changed)
            assert tuple(frozenset(values) for values in actual) == (tracked, stack_keys)
            totals["cases"] += 1
            totals["register_updates"] += len(changed[0])
            totals["stack_updates"] += len(changed[1])
            totals["preserved_resources"] += len(tracked) + len(stack_keys) - sum(map(len, changed))
            totals["cleared_link_sets"] += sum(bool(links) for values, updates in zip(before, changed, strict=True)
                                               for key in updates for links in values[key][1:])
            totals["admitted_calls"] += admitted
            digest.update(json.dumps((row, access, admitted, nested, [sorted(values.items()) for values in actual])).encode())
    return dict(**totals, result_sha256=digest.hexdigest())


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
    probe = ResourceWriteProbe(image)
    result = dict(sha256=digest, **observe(args.dll, image, probe), comparison=compare(image, probe))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
