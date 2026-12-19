"""Verify the original bounds on retained-function ordinals and native removal."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RBP, UC_X86_REG_RIP

from ..reference.profile_records import BRANCH
from .audit_intel_filtered_function_removal import BASE, FunctionRemovalProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_x86_shortening import map_ranges


ENTRY, MARKED, DONE = 0x183FAB, 0x18416A, 0x18423C
BEFORE, AFTER, DISABLED = 0x1E0, 0x1E8, 0xFFFFFFFF
RANGES = {
    "filter_retained_functions_by_ordinal": (ENTRY, DONE),
    "collect_ordered_function_addresses": (0x1ED250, 0x1ED409),
    "get_function_entry_before_removal": (0x141110, 0x141441),
}


def observe(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, {
        **RANGES, "initialize_before_and_after": (0x65A69, 0x65B29),
    })
    assert rip_target(code[ENTRY], 1) == OPTIONS_GLOBAL
    for site, name in ((0x65A88, "DebugNoOptimizeFuncBefore"), (0x65AE8, "DebugNoOptimizeFuncAfter")):
        assert image.get_string_at_rva(rip_target(code[site], 1)) == ("Settings::" + name).encode("ascii")
    for site, operands in (
        (0x65A70, "dword ptr [rbp + 0x1354], 0xffffffff"), (0x65AD0, "dword ptr [rbp + 0x1358], 0xffffffff"),
        (0x183FB2, "rcx, qword ptr [rax + 0x1e0]"), (0x183FB9, "rdx, qword ptr [rax + 0x1e8]"),
        (0x184157, "edx, r14d"), (0x18415A, "r9b"), (0x184163, "edx, r15d"),
        (0x184166, "0x184144"), (0x18418A, "0x19d450"), (0x1841D8, "0x1af350"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class DebugRangeProbe(FunctionRemovalProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (DONE, DONE + 7)), UC_PROT_READ | UC_PROT_EXEC,
                   reuse_pages=True)
        self.machine.hook_add(UC_HOOK_CODE, self.capture_queue, begin=MARKED, end=MARKED)

    def capture_queue(self, vm, address, size, data):
        assert self.marked is None
        first, last = self.get(self.frame + 0x600, "2Q")
        self.marked = [self.get(row, "QB") for row in range(first, last, 16)]
        self.queue_memory = first

    def filter_range(self, functions, branches, hot, before_limit, after_limit):
        old_result = self.replay(0x1000, "", (), functions, branches, hot)
        index = self.read_index()
        assert tuple(index) == old_result["retained"] == hot
        options, lower, upper = (self.reserve(size) for size in (0x1F0, 0x38, 0x38))
        self.put(OPTIONS_GLOBAL, "Q", options)
        self.put(options + BEFORE, "2Q", lower, upper)
        self.put(lower + 0x30, "I", before_limit)
        self.put(upper + 0x30, "I", after_limit)

        self.marked, self.queue_memory = None, None
        before = set(self.allocations)
        excluded = [key for i, key in enumerate(index) if (before_limit != DISABLED and i < before_limit) or i > after_limit]
        retained = {key: value for key, value in index.items() if key not in excluded}
        released = {index[key][0] for key in excluded}
        for key in excluded:
            released.update(self.owned[key])
        original_edges = self.read_tree(self.output + 0x20)
        self.machine.reg_write(UC_X86_REG_RBP, self.frame)
        self.machine.emu_start(ENTRY, DONE, count=100_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == DONE
        if index and (before_limit != DISABLED or after_limit != DISABLED):
            assert self.marked == [(BASE + key, int(key in excluded)) for key in index]
            assert self.queue_memory not in self.allocations
        else:
            assert self.marked is None
        assert self.read_index() == retained and set(self.allocations) == before - released
        assert self.read_tree(self.output + 0x20) == original_edges
        return dict(before=before_limit, after=after_limit, input=hot, removed=excluded,
                    retained=list(retained), released=len(released))


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel translator SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ranges = observe(dll, image)
    probe = DebugRangeProbe(image)
    candidates = (0x100, 0x160, 0x1B0, 0x1F0, 0x270, 0x300, 0x3C0, 0x450)
    functions = [(start, start + 16, ((start, start + 8, start + 6), (start + 8, start + 16, start + 13)),
                  ((1,), ())) for start in candidates]
    hot_sets = (candidates, candidates[1::2], ())
    limits = ((DISABLED, DISABLED), (0, DISABLED), (DISABLED, 0), (2, DISABLED), (DISABLED, 2),
              (2, 2), (3, 2), (7, 7), (0, 0x80000000), (0x80000000, DISABLED))
    results = []
    for hot, (start, stop) in product(hot_sets, limits):
        branches = b"".join(BRANCH.pack(0, 0, base + 6, base + 8, 21, 1) for base in hot)
        results.append(probe.filter_range(functions, branches, hot, start, stop))
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, defaults=dict(before=DISABLED, after=DISABLED), cases=results,
                comparison=dict(runs=len(results), considered=sum(len(row["input"]) for row in results),
                                removed=sum(len(row["removed"]) for row in results),
                                released=sum(row["released"] for row in results)),
                fixtures=["native frequency filter and decoded function CFGs", "configured ordinal bounds"])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
