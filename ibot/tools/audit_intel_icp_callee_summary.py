"""Replay Intel's primary per-function register summary producer."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX

from .audit_intel_icp_aggressive_index import EAX, RCX, RDX
from .audit_intel_icp_builders import VTABLE
from .audit_intel_icp_callee_liveness import FIND_SYMBOL, RANGES as LOOKUP_RANGES, TARGET_SLOT
from .audit_intel_icp_index_vector import HEAP, HEAP_SIZE, IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_jump_validation import BC
from .audit_intel_icp_live_calls import CONSTRUCT, RANGES as CALL_RANGES
from .audit_intel_icp_live_solver import OPCODES
from .audit_intel_icp_live_transfer import PRESERVED_ROOTS, REGISTER_COUNT
from .audit_intel_icp_target_vector import R11, TAIL_CALL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_register_aliases import MRI, RegisterAliasProbe


WORKER, CALLBACK, GET_SUMMARY = 0x822990, 0x822E60, 0x8226A0
CALLBACK_TABLE = 0x1D9ED48
MODIFIED_SLOT, MODIFIED_REGS = 0x680, 0x30F7E0
RANGES = {
    "construct_primary_summary": (WORKER, 0x822C8E),
    "primary_summary_callback": (CALLBACK, 0x822E6C),
    "get_or_insert_summary": (GET_SUMMARY, 0x8227B7),
    "modified_registers_with_overlap": (MODIFIED_REGS, 0x30FB12),
}
SUPPORT = (
    *(CALL_RANGES[name] for name in ("construct_register_analysis", "fill_unknown_mask", "set_all_bits")),
    LOOKUP_RANGES["read_plain_symbol_reference"],
    LOOKUP_RANGES["find_function_for_symbol"],
)
FIXTURES = 0x1440000
ANALYSIS, CAPTURE, QUERY, CALLER, CALLEE, OTHER, BLOCKS, BLOCK_LISTS, INSTRUCTIONS, OPERANDS, SYMBOL_EXPR, TARGET, MAP = (
    FIXTURES + offset for offset in (0, 0x80, 0xA0, 0x200, 0x700, 0xC00, 0x1200, 0x1B00, 0x2000,
                                     0x3000, 0x6100, 0x6140, 0x6200)
)
ALL_REGISTERS = frozenset(range(REGISTER_COUNT))
LOCAL_OPS = {
    **OPCODES,
    "load_eax": (0x9DF, ((REGISTER, EAX), (REGISTER, RCX), (IMMEDIATE, 1), (REGISTER, 0),
                         (IMMEDIATE, 0), (REGISTER, 0)), (EAX,), (RCX,)),
    "leave": (0x831, (), (0x34, 0x3D), (0x34, 0x3D)),
    "mov_rbx": (0x9F1, ((REGISTER, 0x35), (REGISTER, RDX)), (0x35,), (RDX,)),
    "cfi": (3, ((IMMEDIATE, 1),), (), ()),
}
CALLS = {
    "direct": (0x454, ((SYMBOL, SYMBOL_EXPR),)),
    "indirect": (0x455, ((REGISTER, R11),)),
    "tail": (0x797, ((SYMBOL, SYMBOL_EXPR), (IMMEDIATE, 4), (MARKER, 0), (IMMEDIATE, TAIL_CALL))),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    assert struct.unpack("<Q", read_rva(image, CALLBACK_TABLE + 0x10, 8))[0] == base + CALLBACK
    assert struct.unpack("<Q", read_rva(image, VTABLE + MODIFIED_SLOT, 8))[0] == base + MODIFIED_REGS
    for site, mnemonic, operands in (
        (0x822A06, "cmp", "byte ptr [rdi + 0xf8], 0"), (0x822A13, "movzx", "eax, byte ptr [rdi + 0x2b]"),
        (0x822A8F, "call", "qword ptr [rax + 0x680]"),
        (0x822A9A, "cmp", "qword ptr [r14 + 0x10], 0"),
        (0x822AC8, "call", "0x2ffc00"), (0x822B13, "call", "0x30e0b0"),
        (0x822B22, "call", "0x8227c0"), (0x822B40, "cmp", "qword ptr [rax], -1"),
        (0x822C24, "xor", "dil, dil"), (0x822C35, "mov", "dil, 1"),
        (0x30F883, "xor", "r8d, r8d"), (0x30F9D3, "xor", "r8d, r8d"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, callback_table=CALLBACK_TABLE, modified_register_slot=MODIFIED_SLOT,
                synthetic_inputs=["decoded functions", "symbol associations", "CRT and shared lock services"])


class PrimarySummaryProbe(RegisterAliasProbe):
    def __init__(self, image):
        super().__init__(image)
        for page in (0x6BD000, 0x822000):
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for begin, end in (*RANGES.values(), *SUPPORT):
            self.machine.mem_write(begin, read_rva(image, begin, end - begin))
        self.machine.mem_map(FIXTURES, 0x7000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(VTABLE + MODIFIED_SLOT, "Q", MODIFIED_REGS)
        self.put(VTABLE + TARGET_SLOT, "Q", FIND_SYMBOL)
        self.machine.hook_add(UC_HOOK_CODE, self.note_instruction, begin=0x822A70, end=0x822A70)

    def note_instruction(self, uc, address, size, data):
        self.visited += 1

    def lock(self, uc, address, size, data):
        if uc.reg_read(UC_X86_REG_RCX) != BC + 0x328:
            super().lock(uc, address, size, data)
            return
        assert not self.locked
        self.locked = True

    def unlock(self, uc, address, size, data):
        if uc.reg_read(UC_X86_REG_RCX) != BC + 0x328:
            super().unlock(uc, address, size, data)
            return
        assert self.locked
        self.locked = False

    def setup_summary(self, abi, connected=True, variant=False):
        self.prepare_summary(abi, connected, variant)
        assert self.invoke(CONSTRUCT, ANALYSIS, BC, BC + 0xB0, 0) == ANALYSIS
        assert self.get(ANALYSIS + 0x40, "I") == (int(abi),)

    def prepare_summary(self, abi, connected=True, variant=False):
        self.setup_analysis(abi)
        self.machine.mem_write(FIXTURES, bytes(0x7000))
        self.put(BC + 0x3F0, "Q", MRI)
        self.put(CAPTURE + 8, "Q", ANALYSIS)
        self.put(SYMBOL_EXPR, "B3xIQQ", 2, int(variant), 0, TARGET)
        self.put(BC + 0x2F0, "Q", MAP)
        self.put(BC + 0x300, "Q", MAP + 0x20)
        self.put(BC + 0x318, "Q", 0)
        node = MAP + 0x40 if connected else MAP
        self.put(MAP + 0x20, "QQ", node, node)
        self.put(MAP + 0x48, "QQQ", MAP, TARGET, CALLEE)
        self.expected = {}

    def put_function(self, function, program, *, simple=True, state=2):
        number = (function - CALLER) // 0x500
        self.put(function + 0x2B, "B", state)
        self.put(function + 0xF8, "B", int(simple))
        layout = BLOCK_LISTS + 0x40 * number
        self.put(function + 0x3E0, "QII", layout, len(program), len(program))
        for index, block in enumerate(program):
            header = BLOCKS + 0x300 * number + 0x100 * index
            self.put(layout + 8 * index, "Q", header)
            start = INSTRUCTIONS + 0x200 * number + 0x80 * index
            self.put(header, "QQ", start, start + 0x20 * len(block))
            for step, name in enumerate(block):
                opcode, operands, *_ = CALLS[name] if name in CALLS else LOCAL_OPS[name]
                self.prepare_instruction(start + step * 0x20, OPERANDS + 0x1000 * number + 0x400 * index + 0x100 * step,
                                         opcode, operands)

    def predict(self, program, simple, state, shape, connected, variant, abi, *, alternate=None):
        fallback = ALL_REGISTERS
        if abi:
            fallback = fallback - set().union(*(self.use_aliases[reg] for reg in PRESERVED_ROOTS))
        if not simple or state not in (2, 3, 4):
            return fallback, 0
        summaries = self.expected if alternate is None else alternate
        result = set()
        visited = 0
        for block in program:
            for name in block:
                visited += 1
                if name in CALLS:
                    assert name == shape
                    if not self.expected or not connected or variant or shape == "indirect":
                        result.update(fallback)
                    else:
                        result.update(summaries.get(CALLEE, ()))
                else:
                    _, operands, defined, used = LOCAL_OPS[name]
                    if alternate is None:
                        result.update(set().union(*(self.use_aliases[reg] for reg in defined)))
                    else:
                        registers = set(used)
                        registers.update(value for kind, value in operands if kind == REGISTER)
                        result.update(set().union(*(self.def_aliases[reg] for reg in registers)))
                if result == ALL_REGISTERS:
                    return result, visited
        return result, visited

    def summarize(self, function, program, *, abi, simple=True, state=2, shape=None, connected=True, variant=False):
        expected, visits = self.predict(program, simple, state, shape, connected, variant, abi)
        changed = function not in self.expected or self.expected[function] != expected
        self.put(QUERY, "Q", function)
        self.visited = 0
        assert self.invoke(CALLBACK, CAPTURE, QUERY) == int(changed)
        assert self.visited == visits and not self.locked
        self.expected[function] = expected
        assert self.get(ANALYSIS + 0x10, "Q") == (len(self.expected),)
        row = self.invoke(GET_SUMMARY, ANALYSIS + 8, QUERY)
        self.check_mask(row, expected)
        assert self.heap_cursor < HEAP + HEAP_SIZE
        return changed


def compare(probe):
    probe.build()
    counts = dict(function_state=0, local_registers=0, call_summary=0, empty_map_transition=0)
    for abi, simple, state in product((False, True), (False, True), range(6)):
        probe.setup_summary(abi)
        program = (("mov",), ("load_eax", "add", "leave"))
        probe.put_function(CALLER, program, simple=simple, state=state)
        assert probe.summarize(CALLER, program, abi=abi, simple=simple, state=state)
        assert not probe.summarize(CALLER, program, abi=abi, simple=simple, state=state)
        counts["function_state"] += 1

    for abi, program in product((False, True), ((), ((), ()), (("load_eax",),), (("nop", "cfi", "jcc"),),
                                              (("mov_rbx", "add"), ("leave", "load_eax")))):
        probe.setup_summary(abi)
        probe.put_function(CALLER, program)
        assert probe.summarize(CALLER, program, abi=abi)
        assert not probe.summarize(CALLER, program, abi=abi)
        counts["local_registers"] += 1

    for abi, shape, resolution in product(
        (False, True), CALLS, ("stored", "missing", "unknown", "variant", "map_empty"),
    ):
        connected, variant = resolution != "unknown", resolution == "variant"
        probe.setup_summary(abi, connected, variant)
        if resolution != "map_empty":
            function = CALLEE if resolution == "stored" else OTHER
            callee = (("load_eax", "mov_rbx", "add"),)
            probe.put_function(function, callee)
            probe.summarize(function, callee, abi=abi)
        caller = ((shape, "leave"), ("mov", "nop"))
        probe.put_function(CALLER, caller)
        options = dict(abi=abi, shape=shape, connected=connected, variant=variant)
        assert probe.summarize(CALLER, caller, **options)
        changed = probe.summarize(CALLER, caller, **options)
        assert changed == (resolution == "map_empty" and shape != "indirect")
        assert not probe.summarize(CALLER, caller, **options)
        counts["call_summary"] += 1
        counts["empty_map_transition"] += int(changed)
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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(PrimarySummaryProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
