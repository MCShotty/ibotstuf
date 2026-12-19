"""Replay all of Intel's speculative-filter signatures against controlled function bytes."""

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RBP, UC_X86_REG_RCX

from .audit_intel_function_address_list import PREFERRED_TEXT
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_speculative_filter_catalog import LOADED_TEXT, MODULES, SignatureCatalogProbe, describe
from .audit_package_ranges_to_edges import BASE


MAX_START, COMPARE = 0x141000000, 0x1D0B23
RANGES = {
    "require_address_window_and_exact_function_length": (0x1D0A3C, 0x1D0A9C),
    "compare_pattern_segments_except_near_call_segments": (0x1D0AA2, 0x1D0B36),
    "remove_matching_functions": (0x1D0C1C, 0x1D0C99),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    for site, operands in (
        (0x1D0A65, "rdx, 0x140001000"),
        (0x1D0A72, "rcx, qword ptr [r8]"),
        (0x1D0A75, "0x1d09db"),
        (0x1D0A80, "rax, qword ptr [r8 + 8]"),
        (0x1D0B0F, "byte ptr [rdx], 0xe8"),
        (0x1D0B12, "0x1d0ae0"),
        (COMPARE, "0x172c660"),
        (0x1D0B30, "0x1d09c0"),
        (0x1D0C81, "0x1af350"),
        (0x1D0C46, "0x19d450"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


@dataclass(frozen=True)
class Candidate:
    rva: int
    variation: str
    payload: bytes
    should_remove: bool
    comparisons: tuple[tuple[int, int], ...]


def comparison_spans(segments):
    spans, offset = [], 0
    for segment in segments:
        if segment[0] != 0xE8:
            spans.append((offset, len(segment)))
        offset += len(segment)
    return tuple(spans)


def variations(rule, start):
    _, length, segments = rule
    spans = comparison_spans(segments)
    pattern = b"".join(segments)
    padding = length - len(pattern)
    assert padding >= 0
    payload = pattern + b"\x90" * padding
    first, _ = spans[0]
    different = payload[:first] + bytes((payload[first] ^ 1,)) + payload[first + 1:]
    result = [Candidate(start, "different_length", payload + b"\x90", False, ()),
              Candidate(start + 0x1000, "changed_compared_byte", different, False, spans[:1]),
              Candidate(start + 0x2000, "exact", payload, True, spans),
              Candidate(start + 0x3000, "second_exact_candidate", payload, False, ())]
    if any(segment[0] == 0xE8 for segment in segments):
        modified = b"".join(b"\xcc" * len(segment) if segment[0] == 0xE8 else segment for segment in segments)
        result.append(Candidate(start + 0x4000, "changed_entire_call_segments", modified + payload[len(pattern):], True, spans))
    if padding:
        result.append(Candidate(start + 0x4000, "changed_tail_outside_pattern", pattern + b"\xcc" * padding, True, spans))
    return result


class SignatureMatchProbe(SignatureCatalogProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(BASE, 0x30000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(BASE + MAX_START - PREFERRED_TEXT, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.hook_add(UC_HOOK_CODE, self.record_comparison, begin=COMPARE, end=COMPARE)
        self.compared = {}

    def record_comparison(self, vm, address, size, data):
        frame = vm.reg_read(UC_X86_REG_RBP)
        start, = self.get(frame + 0xC8, "Q")
        offset = vm.reg_read(UC_X86_REG_RCX) - start
        self.compared.setdefault(start - BASE, []).append((offset, vm.reg_read(UC_X86_REG_R8)))

    def verify(self, module, enabled, entries, text_rva=0):
        self.compared = {}
        functions = []
        for entry in entries:
            start, end = entry.rva, entry.rva + len(entry.payload)
            functions.append((start, end, ((start, end, start),), ((),)))
            self.machine.mem_write(BASE + start, entry.payload)
        self.put(LOADED_TEXT, "Q", BASE + text_rva)
        options = self.prepare(module, enabled, functions)
        before, index = set(self.allocations), self.read_index()
        expected = {entry.rva: index[entry.rva] for entry in entries if not entry.should_remove}
        released = set()
        for entry in entries:
            if entry.should_remove:
                released.add(index[entry.rva][0])
                released.update(self.owned[entry.rva])
        self.run_worker(options, enabled)
        assert self.read_index() == expected and set(self.allocations) == before - released
        for entry in entries:
            assert tuple(self.compared.get(entry.rva, ())) == entry.comparisons
        assert self.compared.keys() == {entry.rva for entry in entries if entry.comparisons}
        return dict(module=module, enabled=enabled, text_rva=text_rva, candidates=[
            dict(rva=entry.rva, length=len(entry.payload), variation=entry.variation,
                 removed=entry.should_remove, compare_calls=len(entry.comparisons)) for entry in entries
        ])


def compare(probe):
    runs = []
    for module in MODULES:
        rules = probe.invoke(module, True)
        variants = [variations(rule, 0x1000 + index * 0x6000) for index, rule in enumerate(rules)]
        matches = probe.verify(module, True, [entry for entries in variants for entry in entries[:4]])
        matches["signatures"] = [describe(rule)["segment_digest"] for rule in rules]
        runs.append(matches)
        runs.append(probe.verify(module, True, [entry for entries in variants for entry in entries[4:]]))
        for text_rva, offset in ((0, 0), (0, 1), (0x2000, 0), (0x2000, 1)):
            rva = MAX_START - PREFERRED_TEXT + text_rva + offset
            exact = variants[0][2]
            candidate = Candidate(rva, "upper_bound" if offset == 0 else "above_upper_bound",
                                  exact.payload, offset == 0, exact.comparisons if offset == 0 else ())
            runs.append(probe.verify(module, True, (candidate,), text_rva))
    for module, enabled in ((MODULES[-1], False), (MODULES[-1].lower(), True), ("other.dll", True)):
        control = Candidate(0x1000, "exact_bytes_outside_selected_catalog", variants[0][2].payload, False, ())
        runs.append(probe.verify(module, enabled, (control,)))
    return runs


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    runs = compare(SignatureMatchProbe(image))
    cases = [case for run in runs for case in run["candidates"]]
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, runs=runs,
                comparison=dict(native_runs=len(runs), candidates=len(cases),
                                removed=sum(case["removed"] for case in cases),
                                compare_calls=sum(case["compare_calls"] for case in cases)),
                fixtures=["decoded allocation ownership and function extents", "code bytes supplied only in emulator memory",
                          "runtime byte comparison and allocation services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
