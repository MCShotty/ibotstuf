"""Replay the original inliner's interprocedural function order."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_RAX,
    UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from .audit_intel_icp_index_vector import IndexVectorProbe
from .audit_intel_icp_summary_scheduler import POSTORDER, RANGES as SCHEDULER_RANGES, TIMERS_ENABLED, call_postorder
from .audit_intel_inline_traversal import WORKER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_split_function_order import FILL, NativeFunctionEnumeration
from .audit_intel_x86_shortening import map_ranges


SCHEDULE, STOP, TOP_DOWN = 0x367A09, 0x367E2A, 0x2208DD0
CLEANUP, CLEANED_UP = 0x368108, 0x36813C
STACK, PASS_STATE = 0x59C0000, 0x59C8000
RANGES = {
    "choose_order_and_call_inliner": (SCHEDULE, STOP),
    "release_traversal_queues": (CLEANUP, CLEANED_UP),
    "top_down_option": (0x211E48, 0x211E8F),
    "grow_deque": (0x2AA090, 0x2AA22E),
    "destroy_postorder_worklist": (0x2A9F90, 0x2AA090),
    "destroy_disabled_timer": (0x57DD30, 0x57DE80),
    **{name: SCHEDULER_RANGES[name] for name in (
        "collect_postorder", "destroy_summary_queue", "disabled_timer_path",
    )},
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    name = image.get_string_at_rva(rip_target(instructions[0x211E48], 1)).decode("ascii")
    assert name == "use-top-down-order"
    assert instructions[0x211E88].operands[1].imm == 0
    assert rip_target(instructions[0x211E88], 0) == rip_target(instructions[0x367A48], 0) == TOP_DOWN
    for site, mnemonic, operands in (
        (0x367A11, "call", f"{POSTORDER:#x}"), (0x367A4F, "je", "0x367b53"),
        (0x367BB0, "dec", "rbx"), (0x367E06, "cmp", "byte ptr [rdx + 0xf8], 0"),
        (0x367E12, "call", f"{WORKER:#x}"), (0x367E1B, "inc", "qword ptr [r13 + 0x118]"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, ordering_option=dict(name=name, rva=TOP_DOWN, default=False),
                fixtures=["call graph nodes, outgoing edge order and function records", "per-function callback result",
                          "allocator, copy and fill services"])


class NativeInlineScheduling(NativeFunctionEnumeration):
    def install_inline_schedule(self, image):
        self.machine.mem_map(STACK, 0x9000, UC_PROT_READ | UC_PROT_WRITE)
        for page in {TOP_DOWN & -0x1000, TIMERS_ENABLED & -0x1000}:
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ)
        map_ranges(self.machine, image, (*RANGES.values(), (FILL, FILL + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_write(FILL, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.fill, begin=FILL, end=FILL)

    def write_call_graph(self, graph, functions, layout, calls):
        count = len(calls)
        nodes = self.reserve(count * 0x40) if count else 0
        ordered = self.reserve(count * 8) if count else 0
        self.put(graph, "3Q", nodes, nodes + count * 0x40, nodes + count * 0x40)
        self.put(graph + 0x98, "3Q", ordered, ordered + count * 8, ordered + count * 8)
        indices = {function: i for i, function in enumerate(layout)}
        sentinel, buckets = self.reserve(0x20), self.reserve(16)
        links = tuple(self.reserve(0x20) for _ in layout)
        self.put(graph + 0x60, "Q", sentinel)
        self.put(graph + 0x70, "Q", buckets)
        self.put(buckets, "2Q", *((links[-1], links[0]) if links else (sentinel, sentinel)))
        for i, (function, link) in enumerate(zip(layout, links, strict=True)):
            self.put(ordered + 8 * i, "Q", functions[function])
            self.put(link + 8, "3Q", links[i + 1] if i + 1 < count else sentinel, functions[function], i)
            successors = tuple(indices[target] for target in calls[function])
            size = len(successors) * 8
            storage = self.reserve(size) if size else 0
            if successors:
                self.put(storage, f"{len(successors)}Q", *successors)
            self.put(nodes + i * 0x40 + 0x28, "3Q", storage, storage + size, storage + size)

    def visit_in_schedule(self, pass_state, top_down):
        self.put(TOP_DOWN, "B", int(top_down))
        frame = STACK + 0x7900
        for register, value in (
            (UC_X86_REG_RSP, STACK + 0x7800), (UC_X86_REG_RBP, frame), (UC_X86_REG_R12, 0),
            (UC_X86_REG_R13, pass_state), (UC_X86_REG_R14, 0),
        ):
            self.machine.reg_write(register, value)
        self.machine.emu_start(SCHEDULE, STOP, count=750_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == STOP
        self.machine.reg_write(UC_X86_REG_RCX, STACK + 0x7850)
        self.machine.emu_start(CLEANUP, CLEANED_UP, count=100_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == CLEANED_UP


class InlineScheduleProbe(NativeInlineScheduling, IndexVectorProbe):
    heap_size = 0x40000
    max_allocation_size = 0x20000

    def __init__(self, image):
        super().__init__(image)
        self.install_inline_schedule(image)
        map_ranges(self.machine, image, ((WORKER, WORKER + 1),), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_write(WORKER, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.worker, begin=WORKER, end=WORKER)

    def worker(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == PASS_STATE
        function = self.function_ids[uc.reg_read(UC_X86_REG_RDX)]
        self.order.append(function)
        uc.reg_write(UC_X86_REG_RAX, int(function in self.changed))

    def schedule(self, layout, calls, eligible, changed, top_down):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.order, self.changed = [], changed
        self.machine.mem_write(PASS_STATE, bytes(0x200))
        functions = tuple(self.reserve(0x100) for _ in calls)
        self.function_ids = {function: i for i, function in enumerate(functions)}
        for index in eligible:
            self.put(functions[index] + 0xF8, "B", 1)
        self.write_call_graph(PASS_STATE + 0x40, functions, layout, calls)
        allocations = self.allocations.copy()
        self.visit_in_schedule(PASS_STATE, top_down)
        assert self.allocations == allocations
        return tuple(self.order), self.get(PASS_STATE + 0x118, "Q")[0]


def graphs():
    yield ()
    yield ((),)
    for edge_bits in product((False, True), repeat=6):
        edges = iter(edge_bits)
        yield tuple(tuple(target for target in range(3) if source != target and next(edges)) for source in range(3))
    yield ((0, 1, 1), (2, 0), (2, 3), ())
    yield ((1, 2), (3,), (3,), ())
    yield tuple((i + 1,) if i < 31 else (3,) for i in range(32))
    yield tuple(tuple(target for target in (i + 1, i + 3) if target < 32) for i in range(32))


def compare(image):
    probe = InlineScheduleProbe(image)
    totals, witnesses = Counter(), []
    for calls in graphs():
        natural = tuple(range(len(calls)))
        layouts = tuple(dict.fromkeys((natural, natural[::-1], natural[::2] + natural[1::2])))
        for layout, top_down, skip in product(layouts, (False, True), (False, True)):
            eligible = frozenset(i for i in layout if not skip or i % 3 != 1)
            changed = frozenset(i for i in layout if i % 3 != 2)
            order = call_postorder(layout, calls)
            if not top_down:
                order.reverse()
            order = tuple(function for function in order if function in eligible)
            result = probe.schedule(layout, calls, eligible, changed, top_down)
            assert result == (order, sum(function in changed for function in order)), (layout, calls, top_down, skip, result, order)
            totals.update(cases=1, function_visits=len(order), skipped_functions=len(layout) - len(order), modified_functions=result[1])
            if calls == ((1,), (2,), ()) and layout == natural:
                witnesses.append(dict(edges=calls, top_down_option=top_down, skipped_middle=skip, visit_order=order))
    return dict(comparisons=dict(totals), chain_witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
