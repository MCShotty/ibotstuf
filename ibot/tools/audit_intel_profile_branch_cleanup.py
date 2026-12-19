"""Replay the branch and return cleanup at Intel's profile finalizer boundary."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE

from .audit_intel_icp_builders import OPCODE_INDEX, OPCODE_TEXT, VTABLE
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_icp_source_rewrite import RANGES as REWRITE_RANGES
from .audit_intel_icp_target_vector import TAIL_CALL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_profile_block_count_repair import NATIVE_RANGES as CALL_RANGES
from .audit_intel_profile_conditional_tail import ConditionalTailProbe
from .audit_intel_profile_nop_flow import CFI, MOV, NOP
from .audit_intel_x86_shortening import ANALYSIS_VTABLE, DESCRIPTORS, map_ranges


ENTRY, RET, INT3 = 0x296240, 0xE3C, 0x767
TERMINAL_TRAP = 0x22045A0
METHODS = ((VTABLE, 0x20, 0x39A080), (VTABLE, 0xE0, 0x39A130), (VTABLE, 0xF0, 0x30E2F0),
           (VTABLE, 0x478, 0x39E120), (VTABLE, 0x7F0, 0x3AC090),
           (ANALYSIS_VTABLE, 0x20, 0x2DB630), (ANALYSIS_VTABLE, 0x38, 0x2DB6B0), (ANALYSIS_VTABLE, 0x48, 0x2DB6F0))
RANGES = {
    "remove_redundant_branch_or_supply_explicit_return": (ENTRY, 0x29649F),
    "is_conditional_branch": (0x39A080, 0x39A08B),
    "test_conditional_branch_descriptor": (0x2DB630, 0x2DB653),
    "is_control_flow_terminator": (0x30E2F0, 0x30E350),
    "test_terminator_descriptor": (0x2DB6F0, 0x2DB70B),
    "is_int3": (0x39E120, 0x39E12A),
    "create_ret64": (0x3AC090, 0x3AC09E),
    **{name: CALL_RANGES[name] for name in ("recognize_call_or_tail_call", "read_call_bit_from_x86_descriptor", "read_tail_call_annotation")},
    "move_following_instructions": REWRITE_RANGES["move_following_instructions"],
}
FORMS = {"mov": MOV, "nop": NOP, "branch": 0x797, "jump": 0x7AB, "indirect": 0x7A7, "tail": 0x7AB,
         "conditional_tail": 0x797, "call": 0x454, "return": RET, "int3": INT3}


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, method in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (base + method,)
    for opcode, name in ((RET, b"RET64"), (INT3, b"INT3")):
        offset, = struct.unpack("<I", read_rva(image, OPCODE_INDEX + 4 * opcode, 4))
        assert image.get_string_at_rva(OPCODE_TEXT + offset) == name
    assert rip_target(code[0x30E30E], 0) == TERMINAL_TRAP
    for site, operands in (
        (0x2962A3, "eax, 1"), (0x2962CB, "qword ptr [rax + 0x20]"), (0x2962F8, hex(0x2AF220)),
        (0x296321, "dword ptr [rdi + 0x20], r15d"), (0x29632B, "dword ptr [rdi + 0x50], r15d"),
        (0x296335, "byte ptr [rdi + 0xb0], r15b"), (0x2963F2, "qword ptr [rax + 0x7f0]"),
        (0x3AC090, "dword ptr [rdx], 0xe3c"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class BranchCleanupProbe(ConditionalTailProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(TERMINAL_TRAP & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        map_ranges(self.machine, image, ((DESCRIPTORS - 32 * RET, DESCRIPTORS - 32 * RET + 0x20),), UC_PROT_READ)

    def seed_methods(self):
        info, = self.get(self.builder + 0x58, "Q")
        builder_methods, = self.get(self.builder, "Q")
        analysis, analysis_methods = self.reserve(0x10), self.reserve(0x50)
        self.put(self.builder + 0x50, "Q", analysis)
        self.put(analysis, "2Q", analysis_methods, info)
        for table, slot, method in METHODS:
            self.put((builder_methods if table == VTABLE else analysis_methods) + slot, "Q", method)

    def instruction(self, form):
        if form == "cfi":
            return CFI, ((IMMEDIATE, 3),)
        operands = ()
        if form == "mov":
            operands = ((REGISTER, 0x33), (REGISTER, 0x36))
        if form == "indirect":
            operands = ((REGISTER, 0x33),)
        if form in ("branch", "tail", "conditional_tail", "jump", "call"):
            operands = ((SYMBOL, self.new_expression(0x5400100)),)
        if form in ("branch", "conditional_tail"):
            operands += ((IMMEDIATE, 4),)
        if form == "tail":
            operands += ((MARKER, 0), (IMMEDIATE, TAIL_CALL | 1))
        if form == "conditional_tail":
            operands += ((MARKER, 0), (IMMEDIATE, (5 << 56) | 0x1234))
        return FORMS[form], operands

    def clean(self, forms, simple, predecessors, handlers, landing, successors, spare, *, terminal_trap=False):
        function = self.setup_tail_fixture(0x3F800000, 73)
        self.seed_methods()
        self.put(TERMINAL_TRAP, "B", terminal_trap)
        self.put(function + 0xF8, "B", simple)
        block, vector = self.reserve(0xD0), self.reserve(8)
        self.put(vector, "Q", block)
        self.put(function + 0x3E0, "QII", vector, 1, 1)
        self.put(block + 0x68, "Q", function)
        self.put(block + 0x20, "I", predecessors)
        self.put(block + 0x50, "I", handlers)
        self.put(block + 0xB0, "B", landing)
        self.put(block + 0xA8, "I", forms.count("cfi"))
        self.put(block + 0x98, "Q", 107)
        targets = tuple(self.reserve(0xD0) for _ in range(successors))
        profile = [(17 + i, 31 + i) for i in range(successors)]
        words = self.seed_edges(block, targets, profile)
        begin = self.reserve(32 * (len(forms) + spare)) if forms or spare else 0
        self.put(block, "3Q", begin, begin + 32 * len(forms), begin + 32 * (len(forms) + spare))
        for index, form in enumerate(forms):
            address = begin + 32 * index
            opcode, operands = self.instruction(form)
            storage = self.reserve(16 * len(operands)) if operands else address + 0x20
            self.put(address, "IIQQII", opcode, 0, 0x600 + index, storage, len(operands), len(operands))
            for i, operand in enumerate(operands):
                self.put(storage + 16 * i, "B7xQ", *operand)
        initial = [self.normalized(begin + 32 * i) for i in range(len(forms))]
        self.call(ENTRY, function)
        final, end, capacity = self.get(block, "3Q")
        assert final <= end <= capacity and (end - final) % 32 == 0
        assert self.get(block + 0x98, "Q") == (107,)
        assert self.get(block + 0xA8, "I") == (forms.count("cfi"),)
        assert [self.get(words + i * 16, "2Q") for i in range(successors)] == profile
        actual = [self.normalized(address) for address in range(final, end, 32)]
        return initial, actual, final != begin


def compare(image):
    probe = BranchCleanupProbe(image)
    shapes = ((), ("cfi", "cfi"), *(("mov", form) for form in FORMS),
              *(("mov", form, "cfi", "cfi") for form in FORMS))
    totals = dict(cases=0, removed_branches=0, appended_returns=0, grown_blocks=0)
    digest, witnesses = hashlib.sha256(), []
    for forms, simple, (pred, handlers, landing), successors, spare in product(
        shapes, (0, 1), ((0, 0, 0), (1, 0, 0), (3, 1, 0), (1, 0, 1)), (0, 1, 2), (0, 2),
    ):
        initial, actual, grown = probe.clean(forms, simple, pred, handlers, landing, successors, spare)
        tail = next((i for i in reversed(range(len(forms))) if forms[i] != "cfi"), None)
        expected = initial.copy()
        appended = False
        if simple and tail is not None:
            if successors == 1 and forms[tail] in ("branch", "conditional_tail"):
                expected.pop(tail)
                totals["removed_branches"] += 1
            if successors == 0 and pred and not handlers and not landing and forms[tail] in ("mov", "nop"):
                expected.append((RET, []))
                totals["appended_returns"] += 1
                appended = True
        assert actual == expected and grown == (appended and spare == 0), (forms, simple, pred, handlers, landing, successors, actual, expected)
        totals["cases"] += 1
        totals["grown_blocks"] += grown
        digest.update(json.dumps(actual).encode("ascii"))
        if simple and pred == 1 and not handlers and not landing and spare == 0:
            witnesses.append(dict(input=forms, successors=successors, final=[row[0] for row in actual]))
    return dict(**totals, output_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel translator SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(dll_sha256=digest, ranges=observe(args.dll, image), comparison=compare(image),
                  fixtures=["decoded CFG and x86 instructions", "allocation and copy services", "ordinary terminator classification setting"])
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
