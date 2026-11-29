"""Connect Intel's exception boundary flags to the original function removal pass."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ..reference.profile_records import BRANCH
from .audit_intel_filtered_function_removal import FILTERED, FunctionRemovalProbe
from .audit_intel_function_boundary_reconciliation import RECONCILED, BoundaryProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_x86_shortening import map_ranges
from .audit_package_decoded_function_filter import TO_REMOVE
from .audit_package_ranges_to_edges import BASE


UNSAFE_REMOVED = 0x183CA9
RANGES = {"queue_and_remove_functions_with_the_unsafe_flag": (RECONCILED, UNSAFE_REMOVED)}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert rip_target(code[RECONCILED], 1) == OPTIONS_GLOBAL
    for site, operands in (
        (0x183A58, "rcx, qword ptr [rax + 0x238]"),
        (0x183A63, hex(UNSAFE_REMOVED)),
        (0x183AD2, "byte ptr [rax + 0x9f], 0"),
        (0x183AFA, "r9d, 0xd"),
        (0x183B00, "0x16d1b0"),
        (0x183B0B, "0xa0cc0"),
        (0x183C48, "0x1af350"),
        (0x183C59, "0x3ba304"),
        (0x183C0D, "0x19d450"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class UnsafeFilterProbe(FunctionRemovalProbe, BoundaryProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, RANGES.values(), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.capture_reconciliation, begin=RECONCILED, end=RECONCILED)

    def capture_reconciliation(self, vm, address, size, data):
        self.reconciled = {start: (self.get(function + 8, "Q")[0], self.get(function + 0x9F, "B")[0])
                           for start, (_, function) in self.read_index().items()}

    def record_reason(self, vm, address, size, data):
        assert vm.reg_read(UC_X86_REG_RCX) == self.frame + 0x40 and vm.reg_read(UC_X86_REG_R9) == 13
        self.reasons.append((vm.reg_read(UC_X86_REG_RDX) - BASE, vm.reg_read(UC_X86_REG_R8) - BASE))

    def purge(self, functions, branches, hot, initial, extents, expected, unsafe, spec, debug):
        first_filter = self.replay(0x1000, "", (), functions, branches, hot)
        index = self.read_index()
        assert first_filter["retained"] == tuple(hot)
        assert set(initial) == set(expected) == set(index)
        vm = self.machine
        original_stack = vm.reg_read(UC_X86_REG_RSP)
        self.make_exception_extents(extents)
        for start, (flagged, lacks_extent) in initial.items():
            function = index[start][1]
            self.put(function + 0x9A, "B4xB", lacks_extent, flagged)
        vm.mem_write(BASE + 0x14F, b"\xc3")
        previous, = self.get(OPTIONS_GLOBAL, "Q")
        options, unsafe_option, spec_option, debug_head = (self.reserve(size) for size in (0x248, 0x38, 0x38, 0x28))
        vm.mem_write(options, bytes(vm.mem_read(previous, 0x1D8)))
        self.put(OPTIONS_GLOBAL, "Q", options)
        self.put(options + 0x238, "2Q", unsafe_option, spec_option)
        self.put(unsafe_option + 0x30, "I", unsafe)
        self.put(spec_option + 0x30, "I", spec)
        debug_option, = self.get(options + 0x1C8, "Q")
        self.put(debug_option + 0x30, "I", debug)
        self.put(debug_head, "3QH", debug_head, debug_head, debug_head, 0x101)
        self.put(self.frame + 0x258, "Q", debug_head)
        expected_retained = {start: value for start, value in index.items() if not unsafe or expected[start][1] == 0}
        purged = [key for key in index if key not in expected_retained]
        before = set(self.allocations)
        released = set()
        for key in purged:
            released.add(index[key][0])
            released.update(self.owned[key])
        self.reconciled, self.reasons = {}, []
        vm.reg_write(UC_X86_REG_RSP, original_stack)
        vm.reg_write(UC_X86_REG_RBP, self.frame)
        self.stop_site = UNSAFE_REMOVED
        try:
            vm.emu_start(FILTERED, UNSAFE_REMOVED, count=100_000)
        finally:
            self.stop_site = TO_REMOVE
        assert vm.reg_read(UC_X86_REG_RIP) == UNSAFE_REMOVED
        assert self.reconciled == expected and self.read_index() == expected_retained
        assert set(self.allocations) == before - released
        assert self.reasons == ([(key, key + expected[key][0]) for key in purged] if debug else [])
        return dict(exception_rows=len(extents), unsafe=unsafe, speculative=spec, debug=debug, reconciled=self.reconciled,
                    excluded=purged, retained=tuple(expected_retained), reasons=self.reasons, freed_allocations=len(released))


def compare(probe):
    functions, branches = [], []
    sizes = {0x90: 8, 0x100: 0x10, 0x140: 0xE, 0x188: 6, 0x1C0: 8, 0x200: 8, 0x240: 0x10}
    for start, size in sizes.items():
        layout = ((start, start + 2, start + 1), (start + 2, start + size, start + 3))
        functions.append((start, start + size, layout, ((1,), ())))
        branches.append(BRANCH.pack(0, 0, start + 1, start + 2, 19 if start == 0x90 else 31, 3))
    branches = b"".join(branches)
    hot = tuple(start for start in sizes if start != 0x90)
    initial = {start: (int(start in (0x100, 0x200)), int(start == 0x1C0)) for start in hot}
    full = ((0x100, 0x110), (0x140, 0x150), (0x180, 0x190), (0x240, 0x250))
    results = []
    for extents, unsafe, spec, debug in product((full, full[:1], ()), (False, True), (False, True), (False, True)):
        expected = {start: (sizes[start], initial[start][0]) for start in hot}
        if extents:
            expected[0x100] = (0x10, 0)
        if extents == full:
            expected[0x140] = (0x10, int(spec))
            expected[0x188] = (6, 1)
            expected[0x1C0] = (8, 1)
        results.append(probe.purge(functions, branches, hot, initial, extents, expected, unsafe, spec, debug))
    return results


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    results = compare(UnsafeFilterProbe(image))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=results,
                comparison=dict(runs=len(results), decisions=sum(len(row["reconciled"]) for row in results),
                                removed=sum(len(row["excluded"]) for row in results),
                                reason_calls=sum(len(row["reasons"]) for row in results)),
                fixtures=["decoded functions and profile counts", "exception-derived start and end pairs",
                          "initial decoded descriptor flags and empty debug address index"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
