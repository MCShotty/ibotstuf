"""Replay Intel's alternate callee register summary producer."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE

from .audit_intel_icp_builders import VTABLE
from .audit_intel_icp_callee_summary import (
    ANALYSIS, CALLEE, CALLER, CALLS, CAPTURE, GET_SUMMARY, OTHER, QUERY, PrimarySummaryProbe,
)
from .audit_intel_icp_index_vector import HEAP, HEAP_SIZE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva


CALLBACK, WORKER = 0x822EA0, 0x821C60
CALLBACK_TABLE = 0x1D9ED78
COLLECT_SLOT, COLLECT_REGISTERS = 0x698, 0x310300
RANGES = {
    "construct_alternate_mask": (WORKER, 0x821E73),
    "compare_and_store_alternate_mask": (CALLBACK, 0x822FC9),
    "collect_register_operands_and_implicit_reads": (COLLECT_REGISTERS, 0x310621),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, slot, target in ((CALLBACK_TABLE, 0x10, CALLBACK), (VTABLE, COLLECT_SLOT, COLLECT_REGISTERS)):
        assert struct.unpack("<Q", read_rva(image, table + slot, 8))[0] == base + target
    for site, mnemonic, operands in (
        (0x822ED4, "call", "0x821c60"), (0x822F65, "add", "rcx, 0x18"),
        (0x822F6C, "call", "0x8226a0"), (0x821D3D, "call", "qword ptr [rax + 0x698]"),
        (0x821D48, "cmp", "qword ptr [r14 + 0x10], 0"),
        (0x821D84, "mov", "rdx, qword ptr [r14 + 0x18]"),
        (0x31037C, "movzx", "eax, byte ptr [rdx + 8]"),
        (0x3103A4, "mov", "r8b, 1"), (0x3104E7, "mov", "r8b, 1"),
        (0x3104D6, "add", "rdx, qword ptr [rdi + 0x10]"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, callback_table=CALLBACK_TABLE, operand_collector_slot=COLLECT_SLOT,
                synthetic_inputs=["decoded functions", "symbol associations", "CRT and shared lock services"])


class AlternateSummaryProbe(PrimarySummaryProbe):
    def __init__(self, image):
        super().__init__(image)
        for begin, end in RANGES.values():
            self.machine.mem_write(begin, read_rva(image, begin, end - begin))
        self.put(VTABLE + COLLECT_SLOT, "Q", COLLECT_REGISTERS)
        self.machine.hook_add(UC_HOOK_CODE, self.note_instruction, begin=0x821D20, end=0x821D20)

    def setup_summary(self, abi, connected=True, variant=False):
        super().setup_summary(abi, connected, variant)
        self.alternate = {}

    def summarize_alternate(self, function, program, *, abi, simple=True, state=2,
                            shape=None, connected=True, variant=False):
        expected, visits = self.predict(program, simple, state, shape, connected, variant, abi,
                                        alternate=self.alternate)
        changed = function not in self.alternate or self.alternate[function] != expected
        self.put(QUERY, "Q", function)
        self.visited = 0
        assert self.invoke(CALLBACK, CAPTURE, QUERY) == int(changed)
        assert self.visited == visits and not self.locked
        self.alternate[function] = expected
        assert self.get(ANALYSIS + 0x10, "Q") == (len(self.expected),)
        assert self.get(ANALYSIS + 0x20, "Q") == (len(self.alternate),)
        row = self.invoke(GET_SUMMARY, ANALYSIS + 0x18, QUERY)
        self.check_mask(row, expected)
        assert self.heap_cursor < HEAP + HEAP_SIZE
        return changed


def compare(probe):
    probe.build()
    counts = dict(function_state=0, local_registers=0, call_summary=0, primary_map_transition=0)
    program = (("mov", "load_eax"), ("jcc", "leave"))
    for abi, simple, state in product((False, True), (False, True), range(6)):
        probe.setup_summary(abi)
        probe.put_function(CALLER, program, simple=simple, state=state)
        assert probe.summarize_alternate(CALLER, program, abi=abi, simple=simple, state=state)
        assert not probe.summarize_alternate(CALLER, program, abi=abi, simple=simple, state=state)
        counts["function_state"] += 1

    programs = ((), ((), ()), (("mov",),), (("load_eax",),), (("nop", "cfi", "jcc"),),
                (("mov_rbx", "add"), ("leave", "load_eax")))
    for abi, program in product((False, True), programs):
        probe.setup_summary(abi)
        probe.put_function(CALLER, program)
        assert probe.summarize_alternate(CALLER, program, abi=abi)
        assert not probe.summarize_alternate(CALLER, program, abi=abi)
        counts["local_registers"] += 1

    for abi, shape, resolution in product((False, True), CALLS, (
        "stored", "primary_only", "alternate_only", "unknown", "variant", "empty",
    )):
        connected, variant = resolution != "unknown", resolution == "variant"
        probe.setup_summary(abi, connected, variant)
        callee = (("load_eax", "mov"),)
        probe.put_function(CALLEE, callee)
        if resolution in ("stored", "primary_only", "unknown", "variant"):
            probe.summarize(CALLEE, callee, abi=abi)
        if resolution in ("stored", "alternate_only", "unknown", "variant"):
            probe.summarize_alternate(CALLEE, callee, abi=abi)
        caller = ((shape, "leave"), ("mov", "nop"))
        probe.put_function(CALLER, caller)
        options = dict(abi=abi, shape=shape, connected=connected, variant=variant)
        assert probe.summarize_alternate(CALLER, caller, **options)
        assert not probe.summarize_alternate(CALLER, caller, **options)
        if resolution == "alternate_only":
            probe.put_function(OTHER, callee)
            assert probe.summarize(OTHER, callee, abi=abi)
            changed = probe.summarize_alternate(CALLER, caller, **options)
            assert changed == (shape != "indirect")
            assert not probe.summarize_alternate(CALLER, caller, **options)
            counts["primary_map_transition"] += int(changed)
        counts["call_summary"] += 1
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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(AlternateSummaryProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
