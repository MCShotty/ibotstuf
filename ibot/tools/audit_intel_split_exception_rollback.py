"""Replay Intel's complete split decision with exception bridges and rollback."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP

from ibot.reference.function_splitting import (
    cold_split_size_improves, merge_split_exception_bridges, order_cold_split, plan_split_exception_bridges,
)
from .audit_intel_cold_function_split import ALIGNMENT, MEASURE, METRICS, REORDER, SPLIT, STRATEGY, THRESHOLD
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_exception_bridges import BUILD_BRIDGES, EMIT_CONTEXT, EXPRESSIONS, ExceptionBridgeProbe
from .audit_intel_split_exception_layout import SPLIT_EH
from .audit_intel_split_pipeline import CONTEXT, FUNCTION
from .audit_intel_x86_shortening import map_ranges


MERGE_BRIDGES = 0x37B180
RANGES = {
    "admit_cross_fragment_exception_bridges": (0x37A6C3, 0x37A77D),
    "count_nonempty_fragments": (0x2C3860, 0x2C3893),
    "merge_exception_bridges_into_original_layout": (MERGE_BRIDGES, 0x37B6F4),
    "grow_incoming_bridge_map": (0x37FCD0, 0x37FDBC),
    "move_incoming_bridge_map_entries": (0x37FAF0, 0x37FCD0),
    "find_incoming_bridge_map_entry": (0x361B20, 0x361BD7),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x37A6C3, "cmp", "byte ptr [r14 + 0x426], 0"), (0x37A6E5, "cmp", "byte ptr [r15 + 0xff], 0"),
        (0x37A6F3, "cmp", "byte ptr [r15 + 0xf8], 0"), (0x37A704, "call", "0x2c3860"),
        (0x37A71C, "call", "0x37aab0"), (0x2C388C, "cmp", "ecx, 2"),
        (0x37B40B, "mov", "eax, dword ptr [rbx + 0x14]"), (0x37B4E3, "mov", "r10, qword ptr [r13 + 0x70]"),
        (0x37B607, "mov", "qword ptr [rax + rcx*8], rbx"), (0x37B65A, "mov", "qword ptr [rax + rcx*8], r13"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, native_receipts=["cold-function-split.json", "split-exception-bridges.json"],
                synthetic_inputs=["decoded x86 graph, fragment IDs and exception annotations", "before and after emitted sizes",
                                  "temporary label factory and runtime services"])


class ExceptionRollbackProbe(ExceptionBridgeProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(SPLIT_EH & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(MEASURE, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.observe_bridge_worker, begin=BUILD_BRIDGES, end=BUILD_BRIDGES)
        self.machine.hook_add(UC_HOOK_CODE, self.observe_rollback, begin=MERGE_BRIDGES, end=MERGE_BRIDGES)

    def measure(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == CONTEXT and uc.reg_read(UC_X86_REG_R8) == FUNCTION
        assert uc.reg_read(UC_X86_REG_R9) & 0xFF == 1
        output = uc.reg_read(UC_X86_REG_RDX)
        self.put(output, "2Q", *self.sizes[len(self.measurements)])
        uc.reg_write(UC_X86_REG_RAX, output)
        self.measurements.append(self.layout())

    def layout(self):
        by_pointer = {block: i for i, block in enumerate(self.read_vector(FUNCTION + 0x3E0))}
        ordered = self.read_vector(FUNCTION + 0x410)
        return tuple((by_pointer[block], self.get(block + 0xBC, "I")[0]) for block in ordered)

    def observe_bridge_worker(self, uc, address, size, data):
        self.bridge_requests += 1

    def observe_rollback(self, uc, address, size, data):
        assert self.bridge_targets is None
        descriptor, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x28, "Q")
        table, count, tombstones, capacity = self.get(descriptor, "Q3I")
        owned = self.read_vector(FUNCTION + 0x3E0)
        labels = {self.get(block + 0x70, "Q")[0]: index for index, block in enumerate(owned)}
        rows = (self.get(table + 24 * i, "I4x2Q") for i in range(capacity))
        self.bridge_targets = tuple((labels[bridge], labels[handler]) for _, handler, bridge in rows if handler)
        assert not tombstones and len(self.bridge_targets) == count

    def split_with_exceptions(self, counts, previous, calls, cfi_states, sizes, split_eh, reorder, finalized, context):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.bridge_labels, self.locked, self.measurements, self.sizes = [], False, [], sizes
        self.bridge_requests, self.bridge_targets = 0, None
        self.put(EMIT_CONTEXT + 0xE8, "2Q", EXPRESSIONS, EXPRESSIONS + 0x2000)
        self.put(FUNCTION + 0x2A, "B", 0)
        has_ranges, has_lsda, fixed_load = context
        self.put(FUNCTION + 0xFF, "B", has_ranges)
        self.put(FUNCTION + 0xF8, "B", has_lsda)
        self.put(CONTEXT + 0x424, "B", finalized)
        self.put(CONTEXT + 0x426, "B", fixed_load)
        self.put(SPLIT_EH, "B", split_eh)
        self.put(REORDER, "B", reorder)
        self.put(ALIGNMENT, "I", 2)
        self.put(THRESHOLD, "I", 0)
        self.put(METRICS, "4Q", 0, 0, 0, 0)
        blocks, labels = self.prepare_graph(counts, previous, calls, cfi_states)
        for block, instructions in zip(blocks, calls, strict=True):
            handlers = tuple(dict.fromkeys(blocks[handler] for handler, _ in instructions if handler is not None))
            if handlers:
                storage = self.reserve(8 * len(handlers))
                self.put(storage, f"{len(handlers)}Q", *handlers)
                self.put(block + 0x48, "Q2I", storage, len(handlers), len(handlers))
        self.call(SPLIT, ((UC_X86_REG_RCX, METRICS), (UC_X86_REG_RDX, FUNCTION), (UC_X86_REG_R8, STRATEGY)), count=500_000)
        assert not self.locked
        labels_index = {label: index for index, label in enumerate(labels + tuple(self.bridge_labels))}
        redirects = self.read_redirects(blocks, calls, labels_index)
        owned = self.read_vector(FUNCTION + 0x3E0)
        runtime_jumps = []
        for block in owned[len(blocks):]:
            start, end = self.get(block, "2Q")
            if start != end:
                assert end - start == 32 and self.get(start, "I") == (0x7AB,)
            runtime_jumps.append(start != end)
        return self.layout(), redirects, tuple(runtime_jumps), self.get(METRICS + 0x10, "2Q")


def compare(image):
    probe = ExceptionRollbackProbe(image)
    fixtures = (
        ((80, 35, 14, 0, 0), (0, 0, 0, 0, 0), (((3, 1), (4, 2)), ((3, 7),), ((4, -1),), (), ()), {3: 7, 4: 19}),
        ((80, 0, 14, 21, 0), (0, 0, 0, 0, 0), (((3, 1), (4, 2)), ((3, -7),), ((4, -1),), (), ()), {3: 7, 4: 19}),
        ((80, 35, 0, 0, 27), (0, 0, 1, 1, 1), (((3, 7), (4, 0)), ((4, 4),), ((4, -1),), (), ()), {3: 7, 4: 19}),
        ((80, 0, 14, 0, 29, 30, 10, 11), (0, 0, 0, 0, 0, 0, 2, 2),
         (((5, 1),), ((4, 2),), (), ((5, 7),), (), (), ((4, -1), (5, 9)), ((4, 11),)), {4: 3, 5: 4}),
    )
    counts = Counter(cases=0, accepted=0, rolled_back=0, created_bridges=0, merges=0, shared_handlers=0,
                     attempts_without_layout_change=0, redundant_jumps_removed=0, fixed_load_exclusions=0)
    digest = hashlib.sha256()
    for (number, (samples, previous, calls, cfi_states)), sizes, split_eh, reorder, finalized, context in product(
        enumerate(fixtures), (((70, 0), (20, 50)), ((50, 0), (50, 50))),
        (False, True), (False, True), (False, True), ((True, True, False), (True, True, True), (True, False, False), (False, True, False)),
    ):
        samples, previous, calls = (*samples, 0), (*previous, previous[-1]), (*calls, ())
        has_ranges, has_lsda, fixed_load = context
        handlers = tuple(tuple(handler for handler, _ in row) for row in calls)
        protect_eh = has_ranges and not split_eh
        safe = tuple(not (protect_eh and (i in cfi_states or any(handler is not None for handler in row))) for i, row in enumerate(handlers))
        sort_from = 0 if reorder else safe.index(True) if protect_eh else None
        order, trial_labels = order_cold_split(samples, safe, previous, sort_from=sort_from)
        before = tuple(enumerate(previous))
        trial = tuple(zip(order, trial_labels, strict=True))
        layout_changed = trial != before
        trial_by_block = dict(trial)
        admitted = has_ranges and has_lsda and not fixed_load and len(set(trial_labels)) > 1
        bridges, redirects = plan_split_exception_bridges(tuple(trial_by_block[i] for i in range(len(previous))), handlers) if admitted else ((), handlers)
        with_bridges = (*trial, *((len(previous) + i, fragment) for i, (fragment, _) in enumerate(bridges)))
        trial = tuple(sorted(with_bridges, key=lambda item: item[1]))
        accepted = layout_changed and cold_split_size_improves(sizes[0][0], sizes[1][0], 2, 0)
        rejected = layout_changed and not accepted
        actual = probe.split_with_exceptions(samples, previous, calls, cfi_states, sizes, split_eh, reorder, finalized, context)
        assert probe.bridge_requests == int(admitted)
        assert probe.measurements == ([before, trial] if layout_changed else [before]), (number, context, probe.measurements, before, trial)
        if rejected and bridges:
            assert set(probe.bridge_targets) == {(len(previous) + i, target) for i, (_, target) in enumerate(bridges)}
            merged = merge_split_exception_bridges(range(len(previous)), probe.bridge_targets)
        else:
            assert probe.bridge_targets is None
            merged = tuple(range(len(previous)))
        layout = tuple((index, 0) for index in merged) if rejected else trial
        jump_counts = []
        ordered = tuple(index for index, _ in layout)
        for i, (_, target) in enumerate(bridges):
            ordinal = ordered.index(len(previous) + i)
            redundant = rejected and finalized and ordinal + 1 < len(ordered) and ordered[ordinal + 1] == target
            jump_counts.append(not redundant)
        assert actual == (layout, redirects, tuple(jump_counts), sizes[1] if accepted else (0, 0)), (number, context, actual, layout, redirects, jump_counts)
        counts.update(cases=1, accepted=accepted, rolled_back=rejected, created_bridges=len(bridges),
                      merges=bool(probe.bridge_targets), shared_handlers=len(bridges) - len({target for _, target in bridges}),
                      attempts_without_layout_change=admitted and not layout_changed, redundant_jumps_removed=jump_counts.count(False),
                      fixed_load_exclusions=fixed_load and has_ranges and has_lsda and len(set(trial_labels)) > 1)
        digest.update(json.dumps((number, sizes, split_eh, reorder, finalized, context, probe.bridge_targets, actual)).encode())
    return dict(**counts, result_sha256=digest.hexdigest())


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
