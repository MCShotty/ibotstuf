"""Replay Intel's reconciliation of decoded functions with exception-derived extents."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RIP

from ibot.reference.function_boundaries import reconcile_function_extent
from .audit_intel_filtered_function_removal import FILTERED
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_x86_shortening import map_ranges
from .audit_package_ranges_to_edges import BASE, FUNCTION_MAP, RangeExpansionProbe


RECONCILED = 0x183A51
CANDIDATE = 0x1000
RANGES = {"reconcile_decoded_function_extents": (FILTERED, RECONCILED)}
SETTINGS = {
    "default_unsafe_function_filter": (0x65E90, 0x65EE9),
    "default_speculative_filter": (0x65EE9, 0x65F49),
    "default_use_exception_data_for_discovery": (0x661E9, 0x6624D),
    "gate_exception_table_iteration": (0x1814D1, 0x18151E),
    "register_exception_range": (0x1815AA, 0x181639),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, {**RANGES, **SETTINGS})
    for site, setting in ((0x65EA8, b"DoFilterUnSafe"), (0x65F08, b"DoSpecFilter"),
                          (0x66205, b"UseEHDataForDiscovery")):
        assert image.get_string_at_rva(rip_target(code[site], 1)) == b"Settings::" + setting
    for site, operands in (
        (0x65E90, "dword ptr [rbp + 0x1380], 1"),
        (0x65EF0, "dword ptr [rbp + 0x1384], 0"),
        (0x661F0, "byte ptr [rbp + 0x1b92], 1"),
        (0x1814D8, "rax, qword ptr [rax + 0x280]"),
        (0x1815D5, "0xf0010"),
        (0x181616, "rcx, [rbp + 0x150]"),
        (0x18162A, "qword ptr [rax], rdi"),
        (0x18361A, "byte ptr [rdi + 0x9f], 0"),
        (0x183630, "qword ptr [rbp + 0x158], 2"),
        (0x183691, "byte ptr [rdi + 0x9a], 0"),
        (0x1836F8, "rcx, 2"),
        (0x183709, "rcx, qword ptr [rcx + 0x240]"),
        (0x18371F, "byte ptr [rdi + 0xa0], 0"),
        (0x18377C, "qword ptr [rdi + 8], rax"),
        (0x18391A, "byte ptr [rdi + 0x9f], 1"),
        (0x183A0D, "byte ptr [r15 - 2], 0xeb"),
        (0x183A1F, "byte ptr [r15 - 5], 0xe9"),
        (0x183A41, "byte ptr [r15 - 6], 0xe8"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class BoundaryProbe(RangeExpansionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(BASE, 0x4000, UC_PROT_READ | UC_PROT_WRITE)

    def make_exception_extents(self, rows):
        tree = self.frame + 0x150
        head, key = self.reserve(0x30), self.reserve(8)
        self.put(head, "3QH", head, head, head, 0x101)
        self.put(tree, "2Q", head, 0)
        for start, end in reversed(rows):
            self.put(key, "Q", BASE + start)
            entry = self.call(FUNCTION_MAP, tree, key)
            self.put(entry, "Q", BASE + end)
        assert self.get(tree, "2Q") == (head, len(rows))

    def reconcile(self, start, size, extents, spec, flagged=0, lacks_extent=0, preserve_size=0, suffix=b""):
        self.attach(b"", b"", (BASE,), 0, BASE, 0x4000)
        head = self.make_functions(((start, start + size, (), ()),))
        self.put(self.frame + 0xC0, "2Q", head, 1)
        node, = self.get(head + 8, "Q")
        function, = self.get(node + 0x28, "Q")
        self.make_exception_extents(extents)
        self.put(function + 0x9A, "B4x2B", lacks_extent, flagged, preserve_size)
        options, setting = self.reserve(0x248), self.reserve(0x38)
        self.put(OPTIONS_GLOBAL, "Q", options)
        self.put(options + 0x240, "Q", setting)
        self.put(setting + 0x30, "I", spec)
        self.machine.mem_write(BASE, b"\x40" * 0x4000)
        if suffix:
            end = dict(extents)[start]
            self.machine.mem_write(BASE + end - len(suffix), suffix)
        self.frame_registers()
        self.machine.emu_start(FILTERED, RECONCILED, count=20_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RECONCILED
        actual_start, length = self.get(function, "2Q")
        assert actual_start == BASE + start
        original_flags, value, preserved = self.get(function + 0x9A, "B4x2B")
        assert original_flags == lacks_extent and preserved == preserve_size
        expected = reconcile_function_extent(BASE + start, size, tuple((BASE + a, BASE + b) for a, b in extents),
                                             self.machine.mem_read, call_flag=lacks_extent, exclusion=flagged,
                                             preserve_size=preserve_size, speculative=spec)
        assert (length, value) == expected
        return length, value


def exact_extents(probe):
    start = CANDIDATE
    markers = {
        "other": (b"\x40", 0), "ret": (b"\xc3", 1), "jmp_rel8": (b"\xeb\x31", 2),
        "jmp_rel32": (b"\xe9\x31\x32\x33\x34", 5), "call": (b"\xe8\x31\x32\x33\x34", 0),
        "call_then_nop": (b"\xe8\x31\x32\x33\x34\x90", 6),
        "call_then_int3": (b"\xe8\x31\x32\x33\x34\xcc", 6),
        "call_then_other": (b"\xe8\x31\x32\x33\x34\x91", 0),
    }
    rows = []
    for (name, (tail, minimum)), extent, delta, spec, old, preserve in product(
            markers.items(), (1, 2, 4, 5, 6, 12), (-2, 0, 1, 2), (False, True), (0, 1), (0, 1)):
        size = extent - delta
        if size <= 0:
            continue
        extents = ((start, start + extent), (start + 0x100, start + 0x108))
        active = old == 0 and delta not in (0, 1)
        length = extent if active and not preserve and minimum and extent >= minimum else size
        marked = int(spec) if active else (old if delta else 0)
        result = probe.reconcile(start, size, extents, spec, flagged=old, preserve_size=preserve, suffix=tail)
        assert result == (length, marked), (name, extent, delta, spec, old, preserve, result, (length, marked))
        rows.append((name, extent, size, spec, old, preserve, *result))
    return rows


def overlaps(probe):
    intervals = ((CANDIDATE, CANDIDATE + 0x10), (CANDIDATE + 0x40, CANDIDATE + 0x50))
    cases = (
        (CANDIDATE - 8, 8, False), (CANDIDATE - 8, 9, True),
        (CANDIDATE + 4, 3, True), (CANDIDATE + 4, 0x10, True),
        (CANDIDATE + 0x10, 2, False), (CANDIDATE + 0x20, 0x20, False),
        (CANDIDATE + 0x20, 0x21, True), (CANDIDATE + 0x48, 0x20, True),
        (CANDIDATE + 0x50, 3, False), (CANDIDATE + 0x70, 3, False),
    )
    results = []
    for (start, length, overlaps_record), extents, flag, lacks, spec in product(
            cases, (intervals, intervals[:1], ()), (0, 1, 2), (0, 1), (False, True)):
        expected = flag or int(len(extents) >= 2 and (overlaps_record or lacks))
        actual = probe.reconcile(start, length, extents, spec, flagged=flag, lacks_extent=lacks)
        assert actual == (length, expected), (start, length, extents, flag, lacks, spec, actual, expected)
        results.append((start, length, len(extents), flag, lacks, spec, *actual))
    assert probe.reconcile(CANDIDATE, 0x10, intervals[:1], False, flagged=2) == (0x10, 0)
    assert probe.reconcile(CANDIDATE, 0x12, intervals[:1], True, suffix=b"\xc3") == (0x12, 0)
    return results


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = BoundaryProbe(image)
    exact, overlap = exact_extents(probe), overlaps(probe)
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges,
                defaults={"UseEHDataForDiscovery": 1, "DoFilterUnSafe": 1, "DoSpecFilter": 0},
                exact_columns=["suffix", "exception_extent", "decoded_size", "spec_filter", "initial_flag",
                               "preserve_size", "new_size", "new_flag"], exact=exact,
                overlap_columns=["start", "size", "extent_rows", "initial_flag", "lacks_extent", "spec_filter",
                                 "new_size", "new_flag"], overlap=overlap,
                comparison=dict(cases=len(exact) + len(overlap) + 2, changed_extents=sum(row[2] != row[6] for row in exact),
                                promoted_flags=sum(row[4] == 0 and row[7] != 0 for row in exact)
                                + sum(row[3] == 0 and row[7] != 0 for row in overlap)),
                fixtures=["decoded extent and flag fields", "exception-derived range index keys and values",
                          "terminal bytes in the supplied code extent"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
