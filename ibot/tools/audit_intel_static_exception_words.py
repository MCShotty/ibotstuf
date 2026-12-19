"""Replay native rebasing and range diagnostics for static exception metadata."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP

from ..reference.translation_metadata import apply_runtime_relocations, rebase_static_exception_words
from .audit_intel_function_data_emission import WRITER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_runtime_relocations import BASE, INITIAL, RuntimeRelocationProbe, fixup
from .audit_intel_thunk_function_records import RECORD_SIZE, VTABLE
from .audit_intel_x86_shortening import map_ranges


CHECK_RVA, CHECK_UNWIND = 0xE21A0, 0xE22E0
RANGES = {
    "rebase_exception_words_before_normal_fixups": (0xE1BD3, 0xE1DF2),
    "report_rvas_past_static_extent_end": (CHECK_RVA, 0xE2239),
    "inspect_function_table_and_unwind_trailer": (CHECK_UNWIND, 0xE2447),
}
REPORT_BEGIN = {0xE1CBA, 0xE21CA}
REPORT_END = 0xE2232
END_INFO_REPORT = 0x941C0


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert image.get_string_at_rva(rip_target(code[0xE2207], 1)) == b"rva <= max_rva"
    for site, operands in (
        (0xE1BD3, "r8, qword ptr [rax + 0x360]"), (0xE1BE5, "rax, qword ptr [rax + 0x358]"),
        (0xE1C35, "dword ptr [rax + rsi], edx"), (0xE1C95, "dword ptr [rax + r10], edx"),
        (0xE1D78, "0xe21a0"), (0xE1DD4, "0xe22e0"), (0xE1DE1, "0xe22e0"),
        (0xE21B4, "0xe2232"), (0xE2302, "ecx, 0xc"), (0xE2388, "ebp, 3"),
        (0xE23A2, "bpl, 3"), (0xE23E4, "bpl, 4"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class StaticExceptionProbe(RuntimeRelocationProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (END_INFO_REPORT, END_INFO_REPORT + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_write(END_INFO_REPORT, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.note_bound, begin=CHECK_RVA, end=CHECK_RVA)

    def note_bound(self, vm, address, size, data):
        limit = vm.reg_read(UC_X86_REG_RCX) & 0xFFFFFFFF
        rva = vm.reg_read(UC_X86_REG_RDX) & 0xFFFFFFFF
        self.checks.append((limit, rva))

    def begin_diagnostic(self, vm, address, size, data):
        site, = self.get(vm.reg_read(UC_X86_REG_RSP), "Q")
        if site in REPORT_BEGIN:
            self.put(vm.reg_read(UC_X86_REG_RCX) + 0x29, "B", 0)
            if site == 0xE21CA:
                self.outside.append(self.checks[-1][1])
        else:
            super().begin_diagnostic(vm, address, size, data)

    def end_diagnostic(self, vm, address, size, data):
        if self.get(vm.reg_read(UC_X86_REG_RSP), "Q") != (REPORT_END,):
            super().end_diagnostic(vm, address, size, data)

    def invoke_relocator(self, translated, original):
        buffer, = self.get(WRITER + 0x20, "Q")
        self.machine.mem_write(buffer, self.initial_bytes)
        offsets = self.reserve(4 * len(self.offsets)) if self.offsets else 0
        if offsets:
            self.put(offsets, f"{len(self.offsets)}I", *self.offsets)
        self.put(WRITER + 0x38, "2Q", offsets, offsets + 4 * len(self.offsets))
        rows = self.reserve(len(self.regions) * RECORD_SIZE) if self.regions else 0
        for index, bounds in enumerate(self.regions):
            record = rows + index * RECORD_SIZE
            self.put(record, "Q", VTABLE)
            self.put(record + 0x58, "4I", *bounds)
        self.put(WRITER + 0x60, "2Q", rows, rows + len(self.regions) * RECORD_SIZE)
        return super().invoke_relocator(translated, original)

    def static_fixup(self, data, offsets, regions, section, static, exception):
        self.initial_bytes, self.offsets, self.regions = bytes(data), offsets, regions
        self.checks, self.outside = [], []
        original = 0 if static else BASE
        layout = (fixup(1, 0x5C0, 0x600, 4),)
        reference = bytearray(data)
        if static and exception:
            pairs = [(row[i], row[i + 1]) for row in regions for i in (0, 2)]
            checked = rebase_static_exception_words(reference, offsets, pairs, section)
        else:
            checked = ()
        assert apply_runtime_relocations(reference, layout, (), original, original + section, static=bool(static))
        accepted, actual = self.apply(layout, (), original, original + section, static=static, exception=exception)
        assert accepted and actual == reference
        limit = (section + len(data)) & 0xFFFFFFFF
        assert self.checks == [(limit, rva) for rva in checked]
        assert self.outside == [rva for rva in checked if rva > limit]
        return dict(static=static, exception=exception, rebased_word_offsets=offsets, function_regions=regions,
                    section_rva=section, checked=[rva for _, rva in self.checks], reported=self.outside,
                    buffer_sha256=hashlib.sha256(actual).hexdigest())


def fixtures():
    section = 0x200000
    limit = section + len(INITIAL)
    yield "empty_tables", INITIAL, (), (), section
    words = bytearray(INITIAL)
    offsets = tuple(4 * i for i in range(9)) + (8,)
    for index, value in enumerate((0, 4, 1, 8, 17, 0x100, 0x6FF, 0x700, 0x701)):
        struct.pack_into("<I", words, index * 4, value)
    yield "unrolled_words_and_duplicate", words, offsets, (), section

    info = bytearray(INITIAL)
    for position, unwind in ((0x30, 0x100), (0x54, 0x180), (0x80, 0x6FC), (0xA0, 0x700), (0xB0, 0x6FF)):
        struct.pack_into("<3I", info, position, section + 0x100, limit, section + unwind)
    info[0x100:0x104] = bytes((0x09, 0, 3, 0))
    struct.pack_into("<2I", info, 0x10C, limit + 1, limit - 1)
    info[0x180:0x184] = bytes((0x21, 0, 2, 0))
    struct.pack_into("<3I", info, 0x188, limit + 2, limit + 3, limit)
    info[0x6FC:0x700] = bytes((0x09, 0, 0, 0))
    yield "handler_chain_and_short_trailers", info, (), ((0x30, 0x54, 0x54, 0x60), (0x80, 0x8C, 0xA0, 0xAC),
                                                        (0xB0, 0xBC, 0x40, 0x49), (0xA0, 0x99, 0x40, 0x40)), section
    yield "extent_end_wraps", words, offsets, (), 0xFFFFFC00


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = StaticExceptionProbe(image)
    results = [dict(case=name, **probe.static_fixup(data, offsets, regions, section, static, exception))
               for (name, data, offsets, regions, section), static, exception in product(fixtures(), (0, 1), (0, 1))]
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=results,
                comparison=dict(runs=len(results), checked=sum(len(case["checked"]) for case in results),
                                diagnostics=sum(len(case["reported"]) for case in results)),
                fixtures=["static exception word offsets and function ranges", "memory-only output and diagnostic services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
