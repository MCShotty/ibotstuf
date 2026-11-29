"""Verify the native thunk-overlap mark and the image writer's resulting eligibility bit."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R13, UC_X86_REG_RDI, UC_X86_REG_RIP

from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_speculative_filter_catalog import RETURNED
from .audit_intel_x86_shortening import map_ranges
from .audit_package_profile_queries import INSERT
from .audit_package_ranges_to_edges import BASE, RangeExpansionProbe


MARKED, ELIGIBILITY, DECIDED = 0x183E3F, 0x15037A, 0x150432
RANGES = {
    "mark_overlapping_thunk_candidates": (RETURNED, MARKED),
    "read_mark_and_compute_thunk_eligibility": (ELIGIBILITY, DECIDED),
}
SETTINGS = {
    "report_thunk_overlap_filter": (0x183EE0, 0x183EF3),
    "pass_thunk_eligibility_to_image_writer": (DECIDED, 0x15045A),
    "default_always_thunk": (0x658F0, 0x65949),
    "default_only_thunk_optimized_functions": (0x672DA, 0x67341),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, {**RANGES, **SETTINGS})
    for site, expected in ((0x183EE7, b" marked no-thunk by thunk overlap filter"),
                           (0x65908, b"Settings::AlwaysThunk"), (0x672E1, b"Settings::OnlyThunkOptFunc")):
        assert image.get_string_at_rva(rip_target(code[site], 1)) == expected
    for site, operands in (
        (0x183CDC, "rcx, [rbp + 0x228]"),
        (0x183E12, "r10, 5"),
        (0x183E1A, "0x183d15"),
        (0x183E25, "byte ptr [r10 + 0x9e], 1"),
        (0x183E38, "qword ptr [rbp + 0xdd8], rbx"),
        (0x150381, "rcx, qword ptr [rax + 0x1c0]"),
        (0x150396, "qword ptr [r13 + 0x68], 5"),
        (0x150403, "byte ptr [rax + 0x9e], 0"),
        (0x150410, "rax, qword ptr [rax + 0x340]"),
        (0x15041D, "dword ptr [r13 + 0x418], 2"),
        (0x150452, "r8d, edi"),
        (0x150455, "0xda3a0"),
        (0x658F0, "dword ptr [rbp + 0x1344], 0"),
        (0x6733D, "byte ptr [rax + 0x30], 0"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class ThunkOverlapProbe(RangeExpansionProbe):
    emission_stop = DECIDED

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)

    def make_function(self, start, end, layout, successors):
        function = super().make_function(start, end, layout, successors)
        self.functions[start] = function
        return function

    def make_address_set(self, addresses):
        head, key, result = (self.reserve(size) for size in (0x28, 8, 16))
        self.put(head, "3QH", head, head, head, 0x101)
        tree = self.frame + 0x228
        self.put(tree, "2Q", head, 0)
        self.insertions = 0
        for address in addresses:
            self.put(key, "Q", BASE + address)
            self.machine.reg_write(UC_X86_REG_R8, key)
            self.call(INSERT, tree, result)
        assert self.get(tree, "2Q") == (head, len(set(addresses)))

    def mark(self, candidates, addresses):
        self.attach(b"", b"", (BASE,), 0, BASE, 0x4000)
        self.functions = {}
        head = self.make_functions(tuple((start, start + 24, (), ()) for start, _ in candidates))
        self.put(self.frame + 0xC0, "2Q", head, len(candidates))
        for start, flag in candidates:
            self.put(self.functions[start] + 0x9E, "B", flag)
        self.make_address_set(addresses)
        self.frame_registers()
        vm = self.machine
        vm.emu_start(RETURNED, MARKED, count=30_000)
        assert vm.reg_read(UC_X86_REG_RIP) == MARKED
        selected = {start for start, _ in candidates if any(start < address < start + 5 for address in addresses)}
        flags = {start: self.get(function + 0x9E, "B")[0] for start, function in self.functions.items()}
        assert flags == {start: 1 if start in selected else old for start, old in candidates}
        assert self.get(self.frame + 0xDD8, "Q") == (len(selected),)
        assert self.get(self.frame + 0xC0, "2Q") == (head, len(candidates))
        return flags, len(selected)

    def prepare_emission(self):
        options, self.always, self.only, engine, self.emitted = (self.reserve(size) for size in (
            0x348, 0x38, 0x38, 0x260, 0x420,
        ))
        self.put(OPTIONS_GLOBAL, "Q", options)
        self.put(options + 0x1C0, "Q", self.always)
        self.put(options + 0x340, "Q", self.only)
        self.put(self.frame + 0x3E0, "Q", engine)
        self.put(engine + 0x258, "Q", self.frame + 0xC0)

    def eligible(self, start, size, marker, count, always, only):
        self.put(self.emitted + 0x60, "2Q", BASE + start, size)
        self.put(self.emitted + 0x29, "B", marker)
        self.put(self.emitted + 0x418, "I", count)
        self.put(self.always + 0x30, "I", always)
        self.put(self.only + 0x30, "B", only)
        self.frame_registers((UC_X86_REG_R13, self.emitted))
        vm = self.machine
        vm.emu_start(ELIGIBILITY, self.emission_stop, count=20_000)
        assert vm.reg_read(UC_X86_REG_RIP) == self.emission_stop
        return bool(vm.reg_read(UC_X86_REG_RDI) & 0xFF)


def compare(probe):
    rows = ((0x40, 0), (0x80, 2), (0xC0, 0), (0x100, 1), (0x140, 0), (0x180, 0))
    address_cases = ((), (0x41,), (0x40,), (0x3F, 0x40, 0x44, 0x44, 0x80, 0x85, 0x146),
                     (0x181, 0x144, 0x101, 0xC4, 0x81, 0x41, 0x44),
                     (0x180, 0x145, 0x101, 0xC5, 0x83, 0x40), (0x10, 0x40, 0xC0, 0x1C0))
    assert probe.mark((), (0x44,)) == ({}, 0)
    cases = []
    for addresses in address_cases:
        actual, marks = probe.mark(rows, addresses)
        cases.append(dict(addresses=addresses, flags=[actual[start] for start, _ in rows], marked=marks))
    flags, _ = probe.mark(rows, address_cases[3])
    probe.prepare_emission()
    emission = []
    for start, size, marker, count, always, only in product(
            (*flags, 0x41, 0x12, 0x184), (0, 4, 5, 6), (0, 1), (0, 1, 2, 0xFFFFFFFF), (0, 1), (0, 1)):
        expected = size >= 5 and not flags.get(start, 0) and (always or marker or (not only and count >= 2))
        result = probe.eligible(start, size, marker, count, always, only)
        assert result == bool(expected), (start, size, marker, count, always, only, result)
        emission.append((start, size, marker, count, always, only, result))
    return dict(start_flags=rows, address_sets=cases, flags_at_emission=flags,
                emission_columns=["start", "size", "marker", "count_at_0x418", "always_thunk", "only_thunk_optimized",
                                  "eligible"],
                emission=emission,
                comparison=dict(marking_runs=len(cases) + 2, marked=sum(case["marked"] for case in cases) + cases[3]["marked"],
                                emission_decisions=len(emission), eligible=sum(row[-1] for row in emission)))


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, **compare(ThunkOverlapProbe(image)),
                fixtures=["ordered address set and decoded function extents", "writer descriptor and option fields"],
                verified_defaults={"AlwaysThunk": 0, "OnlyThunkOptFunc": 0})


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
