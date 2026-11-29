"""Verify which module names select Intel's native speculative-filter signature table."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_GS_BASE, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_application_presets import HEAP, STACK
from .audit_intel_filtered_function_removal import FunctionRemovalProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_unsafe_function_filter import UNSAFE_REMOVED
from .audit_intel_x86_shortening import map_ranges
from .audit_package_ranges_to_edges import BASE


INVOKE, RETURNED = UNSAFE_REMOVED, 0x183CC6
WORKER, TABLE_READY = 0x1B0020, 0x1D0997
FRAME, THREAD, HEAP_END = 0x5480000, 0x5482000, HEAP + 0x100000
LOADED_TEXT = 0x22542B0
MODULES = ("GameAssembly.dll", "GameAssembly_Super.dll", "FC_m64d3d12.dll")
RANGES = {
    "gate_speculative_filter": (INVOKE, RETURNED),
    "build_module_catalog_match_signatures_and_remove_functions": (WORKER, 0x1D0E0A),
    "copy_signature_segment_vectors": (0x14F130, 0x14F2FB),
    "copy_signature_group_segments": (0x1EE880, 0x1EE99F),
    "copy_or_assign_signature_groups": (0x1EEA30, 0x1EED48),
    "destroy_signature_groups": (0x1EEF70, 0x1EF022),
    "assign_one_signature_group": (0x1EF0E0, 0x1EF4A6),
    "copy_signature_segment_bytes": (0x1EF5F0, 0x1EF69C),
    "destroy_signature_segment_vectors": (0x127610, 0x1276F2),
    "probe_stack_allocation": (0x5509F0, 0x550A3E),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert read_rva(image, 0x1EC25B0, 16).decode() == MODULES[0]
    left, right = (read_rva(image, address, 16) for address in (0x1EC25A0, 0x1EC2590))
    assert left[6:] == right[:-6] and (left + right[-6:]).decode() == MODULES[1]
    name, end = (code[site].operands[1].imm for site in (0x1D0921, 0x1D092E))
    assert (name.to_bytes(8, "little")[:7] + end.to_bytes(8, "little")).decode() == MODULES[2]
    for site, operands in (
        (INVOKE, "rax, qword ptr [rax + 0x240]"),
        (0x183CB4, hex(RETURNED)),
        (0x183CC1, hex(WORKER)),
        (0x1D0A72, "rcx, qword ptr [r8]"),
        (0x1D0A80, "rax, qword ptr [r8 + 8]"),
        (0x1D0B0F, "byte ptr [rdx], 0xe8"),
        (0x1D0B23, "0x172c660"),
        (0x1D0C81, "0x1af350"),
        (0x1D0C46, "0x19d450"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class SignatureCatalogProbe(FunctionRemovalProbe):
    def __init__(self, image):
        super().__init__(image)
        vm = self.machine
        map_ranges(vm, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(vm, image, ((0x1EC2590, 0x1EC25C0),), UC_PROT_READ, reuse_pages=True)
        vm.mem_map(HEAP + 0x20000, HEAP_END - HEAP - 0x20000, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_map(FRAME, 0x3000, UC_PROT_READ | UC_PROT_WRITE)
        vm.reg_write(UC_X86_REG_GS_BASE, THREAD)
        self.put(THREAD + 0x10, "Q", STACK)
        self.put(LOADED_TEXT, "Q", BASE)
        for address, action in ((WORKER, self.record_worker), (TABLE_READY, self.record_table)):
            vm.hook_add(UC_HOOK_CODE, action, begin=address, end=address)

    def reserve(self, length):
        assert 0 < length < 0x10000 and self.heap + length < HEAP_END - 16
        pointer = self.heap
        self.heap = (pointer + length + 15) & -16
        self.allocations[pointer] = length
        self.machine.mem_write(pointer, bytes(length))
        return pointer

    def record_worker(self, vm, address, size, data):
        self.worker_calls += 1

    def record_table(self, vm, address, size, data):
        frame = vm.reg_read(UC_X86_REG_RBP)
        first, last, limit = self.get(frame + 0x110, "3Q")
        assert first <= last <= limit and (last - first) % 0x28 == 0
        for location in range(first, last, 0x28):
            max_start, length, start, end, limit = self.get(location, "5Q")
            assert start < end <= limit and (end - start) % 0x18 == 0
            segments = []
            for address in range(start, end, 0x18):
                begin, finish, capacity = self.get(address, "3Q")
                assert begin < finish <= capacity
                segments.append(bytes(vm.mem_read(begin, finish - begin)))
            self.rules.append((max_start, length, segments))

    def prepare(self, module, enabled, functions):
        self.attach(b"", b"", (BASE,), 0, BASE, 0x4000)
        self.graphs = []
        self.frame = FRAME
        self.machine.mem_write(FRAME, bytes(0x2000))
        head = self.make_functions(functions)
        self.put(FRAME + 0xC0, "2Q", head, len(functions))
        self.put(FRAME + 0xE88, "Q", self.make_string(module))
        options, flag = self.reserve(0x248), self.reserve(0x38)
        self.put(options + 0x240, "Q", flag)
        self.put(flag + 0x30, "I", enabled)
        return options

    def run_worker(self, options, enabled):
        self.rules, self.worker_calls = [], 0
        vm = self.machine
        for reg, value in ((UC_X86_REG_RBP, FRAME), (UC_X86_REG_RSP, STACK + 0x7800), (UC_X86_REG_RAX, options)):
            vm.reg_write(reg, value)
        vm.emu_start(INVOKE, RETURNED, count=800_000)
        assert vm.reg_read(UC_X86_REG_RIP) == RETURNED and self.worker_calls == enabled

    def invoke(self, module, enabled):
        options = self.prepare(module, enabled, ((0x80, 0x81, (), ()),))
        before, index = set(self.allocations), self.read_index()
        self.run_worker(options, enabled)
        assert self.read_index() == index and set(self.allocations) == before
        return self.rules


def describe(rule):
    max_start, length, segments = rule
    payload = b"".join(struct.pack("<I", len(segment)) + segment for segment in segments)
    skipped = [segment for segment in segments if segment[0] == 0xE8]
    return dict(maximum_preferred_start=max_start, function_length=length, segments=len(segments),
                pattern_bytes=sum(map(len, segments)), call_segments=len(skipped), call_bytes=sum(map(len, skipped)),
                segment_digest=hashlib.sha256(payload).hexdigest())


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = SignatureCatalogProbe(image)
    controls = (*MODULES, MODULES[0].lower(), MODULES[1].upper(), MODULES[2].lower(),
                "C:\\Game\\GameAssembly.dll", "GameAssembly.dll ", "some.dll", "")
    results = []
    for module, enabled in product(controls, (False, True)):
        rules = probe.invoke(module, enabled)
        assert len(rules) == ((1 if module == MODULES[2] else 6) if enabled and module in MODULES else 0)
        results.append(dict(module=module, speculative_filter=enabled, rules=[describe(rule) for rule in rules]))
    catalogs = {case["module"]: case["rules"] for case in results if case["rules"]}
    assert catalogs[MODULES[0]] == catalogs[MODULES[1]]
    assert [row["function_length"] for row in catalogs[MODULES[0]]] == [0x4A, 0x64, 0x2FF, 0x721, 0x1C7, 0x15B]
    assert [row["function_length"] for row in catalogs[MODULES[2]]] == [0x2BE]
    assert all(row["maximum_preferred_start"] == 0x141000000 for rows in catalogs.values() for row in rows)
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=results,
                comparison=dict(cases=len(results), module_names=len(catalogs), distinct_signatures=7),
                fixtures=["module filename and decoded function control", "runtime memory services"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
