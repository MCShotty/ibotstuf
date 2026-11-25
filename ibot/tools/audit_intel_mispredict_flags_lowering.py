"""Replay the native x86 lowering of condition captures, flag formulas and reloads."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.mispredict import (
    BranchPredicate, MASK32, lower_flag_capture, lower_flag_computation, lower_flag_reload,
)
from .audit_intel_mispredict_conditional_lowering import ConditionalLoweringProbe
from .audit_intel_mispredict_flags_compute import FLAGS_VTABLE
from .audit_intel_mispredict_region_entry import node
from .audit_intel_mispredict_rewrite import CONTEXT
from .audit_intel_mispredict_stack_frame import STACK_REG
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


LOWER, LOAD_TERM, COMPUTE = 0x1161390, 0x1161610, 0x1161890
SUBREGISTER, SUBREGISTER_TABLE = 0x3A02C0, (0x2DACF8, 0x2DAF3B)
METHODS = ((FLAGS_VTABLE, 0x18, LOWER), (VTABLE, 0x660, SUBREGISTER), (VTABLE, 0x898, 0x3AB1D0),
           (VTABLE, 0x8A0, 0x3AB3E0), (VTABLE, 0x8A8, 0x3AB630), (VTABLE, 0x8B0, 0x3AB780),
           (VTABLE, 0x8C0, 0x3AB910))
RANGES = {
    "lower_flag_record": (LOWER, 0x116160F),
    "load_predicate_term": (LOAD_TERM, 0x116188A),
    "lower_predicate_formula": (COMPUTE, 0x1161DE9),
    "build_x86_memory_add": (0x3AB1D0, 0x3AB3DF),
    "build_x86_memory_cmp": (0x3AB3E0, 0x3AB625),
    "build_x86_register_and": (0x3AB630, 0x3AB773),
    "build_x86_immediate_xor": (0x3AB780, 0x3AB8B2),
    "build_x86_setcc_memory": (0x3AB910, 0x3ABAF2),
    "get_x86_subregister": (SUBREGISTER, 0x3A02E4),
    "find_byte_register_dispatch": (0x2DA090, 0x2DA0DC),
    "x86_byte_register_mapping": (0x2DA524, 0x2DA70F),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, target in METHODS:
        assert struct.unpack("<Q", read_rva(image, table + slot, 8)) == (base + target,)
    for site, mnemonic, operands in (
        (0x11613A7, "movzx", "r8d, byte ptr [rcx + 0x30]"), (0x1161435, "mov", "ecx, dword ptr [rax + 0x24]"),
        (0x11614F4, "call", "0x1161890"), (0x1161587, "mov", "r8d, dword ptr [r8 + 0x14]"),
        (0x116158E, "call", "qword ptr [rax + 0x8c0]"), (0x11617D8, "mov", "r9d, 1"),
        (0x11618BB, "cmp", "byte ptr [rdx + 8], 2"), (0x1161983, "call", "qword ptr [rax + 0x898]"),
        (0x1161B01, "call", "0x1161610"), (0x1161B1C, "call", "0x1161610"), (0x1161C50, "mov", "r9d, 1"),
        (0x3AB213, "mov", "eax, 0x27f"), (0x3AB42E, "mov", "eax, 0x502"),
        (0x3AB671, "mov", "eax, 0x37c"), (0x3AB7B2, "mov", "eax, 0x4d3b"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    start, end = SUBREGISTER_TABLE
    return dict(ranges=ranges, byte_subregister_table_sha256=hashlib.sha256(read_rva(image, start, end - start)).hexdigest(),
                synthetic_inputs=["staged flag records and predicate trees", "numbered condition and predicate slots",
                                  "runtime allocation"])


class FlagsEmissionProbe(ConditionalLoweringProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (SUBREGISTER_TABLE, (FLAGS_VTABLE, FLAGS_VTABLE + 0x20)),
                   UC_PROT_READ, reuse_pages=True)
        for table, slot, target in METHODS:
            self.put(table + slot, "Q", target)
        self.put(CONTEXT + 0x360, "Q", 0)

    def subregister(self, register):
        return self.call(SUBREGISTER, ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, register), (UC_X86_REG_R8, 1)))

    def slot(self, offset):
        slot = self.reserve(0x28)
        self.put(slot + 0x20, "2I", MASK32, offset)
        return slot

    def flag_record(self, mode, offset, first, second, condition=0, expression=None, conditions=None, parents=None):
        self.reset()
        for mapping, field in ((conditions, 0xB0), (parents, 0xB8)):
            if mapping:
                for label, displacement in mapping.items():
                    self.put(node(label) + field, "Q", self.slot(displacement))
        self.put(node(2) + 0x14, "I", condition)
        if expression is not None:
            self.put(node(1) + 0xA8, "Q", self.seed_predicate(expression))
        slot = self.slot(offset)
        record = self.reserve(0x48)
        self.put(record, "Q24xI4xQ", FLAGS_VTABLE, 6, node(1))
        self.put(record + 0x30, "BxHH2xQQ", mode, first, second, slot, node(2) if not mode else 0)
        return self.emit_record(FLAGS_VTABLE, record)


def compare(image):
    probe = FlagsEmissionProbe(image)
    digest = hashlib.sha256()
    totals = dict(byte_subregisters=0, capture_cases=0, reload_cases=0, ignored_modes=0, formulas=0,
                  accepted_formulas=0, rejected_formulas=0, partially_lowered_formulas=0,
                  conjunctions=0, top_level_not=0, emitted_instructions=0)
    names = (("RAX", "AL"), ("RBX", "BL"), ("RCX", "CL"), ("RDX", "DL"), ("RBP", "BPL"), ("RSP", "SPL"),
             ("RSI", "SIL"), ("RDI", "DIL"), *((f"R{i}", f"R{i}B") for i in range(8, 16)))
    aliases = {probe.names.index(large): probe.names.index(small) for large, small in names}
    for register, byte in aliases.items():
        assert probe.subregister(register) == byte, (register, byte)
        totals["byte_subregisters"] += 1
    for mode, offset, condition in product((0, 2, 3, 255), (0, 7, 8, 15, 127, 128, 4096), range(16)):
        if mode == 0:
            expected = (lower_flag_capture(STACK_REG, offset, condition),)
        elif mode == 2:
            expected = (lower_flag_reload(STACK_REG, offset),)
        else:
            expected = ()
        actual = probe.flag_record(mode, offset, 51, 119, condition)
        assert actual == (True, expected), (mode, offset, condition, actual, expected)
        digest.update(json.dumps(actual).encode())
        totals[{0: "capture_cases", 2: "reload_cases"}.get(mode, "ignored_modes")] += 1
        totals["emitted_instructions"] += len(expected)

    jcc = BranchPredicate("jcc", 0)
    second_jcc = BranchPredicate("jcc", 2)
    parent = BranchPredicate("predicate", 3)
    not_jcc = BranchPredicate("not", terms=(jcc,))
    not_parent = BranchPredicate("not", terms=(parent,))
    and_pair = BranchPredicate("and", terms=(second_jcc, parent))
    formulas = (
        jcc, parent, not_jcc, not_parent, BranchPredicate("and"), BranchPredicate("and", terms=(second_jcc,)),
        and_pair, BranchPredicate("and", terms=(parent, not_jcc, second_jcc)),
        BranchPredicate("and", terms=(jcc, not_parent, BranchPredicate("not", terms=(not_jcc,)), parent)),
        BranchPredicate("and", terms=(jcc, and_pair)), BranchPredicate("and", terms=(and_pair, jcc)),
        BranchPredicate("and", terms=(jcc, BranchPredicate("not", terms=(and_pair,)))),
    )
    for expression, offset, (first, second), displacement in product(
        formulas, (9, 127, 304), ((51, 54), (52, 119), (121, 120), (55, 126)), (0, 96),
    ):
        conditions = {0: displacement, 2: displacement + 1}
        parents = {3: displacement + 2}
        expected = lower_flag_computation(expression, STACK_REG, offset, aliases[first], aliases[second], conditions, parents)
        actual = probe.flag_record(1, offset, first, second, expression=expression, conditions=conditions, parents=parents)
        assert actual == expected, (expression, offset, (first, second), displacement, actual, expected)
        digest.update(json.dumps(actual).encode())
        totals["formulas"] += 1
        totals["accepted_formulas" if actual[0] else "rejected_formulas"] += 1
        totals["partially_lowered_formulas"] += not actual[0] and bool(actual[1])
        totals["conjunctions"] += actual[0] and expression.operator == "and"
        totals["top_level_not"] += actual[0] and expression.operator == "not"
        totals["emitted_instructions"] += len(actual[1])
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
