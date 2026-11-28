"""Replay the native block traversal that feeds the vectorizer's lifting stage."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_GS_BASE, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from .audit_intel_icp_live_transfer import REGISTER_COUNT, RANGES as MASK_RANGES, WORD_COUNT
from .audit_intel_icp_index_vector import SYMBOL, TEMP_LABEL
from .audit_intel_inline_clone_worker import ALIGNED_ALLOCATE, STACK
from .audit_intel_inline_traversal import ALLOCATION_FREE
from .audit_intel_loop_analysis import CODE as LOOP_CODE, DATA as LOOP_DATA, LoopAnalysisProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_exception_bridges import RANGES as VECTOR_RANGES
from .audit_intel_split_function_order import RANGES as STACK_RANGES, TLS
from .audit_intel_split_pipeline import DATA as PIPELINE_DATA, RANGES as PIPELINE_RANGES, SplitMeasurementProbe
from .audit_intel_vectorizer_abstract_groups import VectorizerAbstractProbe
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


TRAVERSE, START_LIFT, AFTER_COPY = 0x298FC0, 0x82A420, 0x82A528
MEMSET = 0x172CE00
RANGES = {
    "select_roots_and_walk_binary_blocks": (TRAVERSE, 0x299AD8),
    "prepare_abstract_function_before_instruction_lift": (START_LIFT, AFTER_COPY),
    "sort_entry_blocks": (0x2AFA00, 0x2AFAE0),
    "lookup_alternate_entry": (0x29C6B0, 0x29C71D),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x2990C6, "call", "0x29c6b0"), (0x29914C, "call", "0x2afa00"), (0x2AFA5F, "cmp", "ecx, dword ptr [rax + 0x80]"),
        (0x29947D, "mov", "qword ptr [rax + rcx*8], r15"), (0x299485, "mov", "rbx, qword ptr [r15 + 0x58]"),
        (0x29958D, "call", "0x2c55e0"), (0x299930, "mov", "rbx, qword ptr [r15 + 0x28]"),
        (0x82A44B, "mov", "qword ptr [rcx + 0x190], r8"), (0x82A4D9, "call", "0x298fc0"),
        (0x82A506, "call", "0x2f6c40"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["decoded adjacency with empty instruction vectors",
                                         "alternate entry and exception successor maps",
                                         "initialized abstract-function object and runtime services"])


class VectorizerLiftOrderProbe(VectorizerAbstractProbe):
    max_allocation_size = 0x5000
    fill = LoopAnalysisProbe.fill
    install_branch_iterators = SplitMeasurementProbe.install_branch_iterators

    def __init__(self, image):
        super().__init__(image)
        code = (*RANGES.values(), *LOOP_CODE, STACK_RANGES["probe_thread_stack"], (MEMSET, MEMSET + 1),
                *(PIPELINE_RANGES[name] for name in (
                    "analyze_decoded_block_branches", "analyze_x86_branches", "classify_terminator",
                    "decrement_instruction_iterator", "compare_instruction_iterators", "read_instruction_iterator",
                    "release_instruction_iterator", "x86_descriptor_terminator",
                )), VECTOR_RANGES["push_owned_block"], MASK_RANGES["fill_words"], MASK_RANGES["assign_words"])
        map_ranges(self.machine, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (*LOOP_DATA, PIPELINE_DATA[-1]), UC_PROT_READ, reuse_pages=True)
        for address in (ALLOCATION_FREE, ALIGNED_ALLOCATE, TEMP_LABEL, MEMSET):
            self.machine.mem_write(address, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.fill, begin=MEMSET, end=MEMSET)
        self.put(VTABLE + 0x700, "Q", 0x3A2BA0)
        self.put(VTABLE + 0xF0, "Q", 0x30E2F0)
        self.install_branch_iterators(image)
        self.machine.mem_map(TLS & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(TLS + 0x10, "Q", STACK)
        self.machine.reg_write(UC_X86_REG_GS_BASE, TLS)

    def list_blocks(self, output, blocks):
        begin, count, capacity = self.get(output, "QII")
        assert count <= capacity
        return tuple(blocks.index(pointer) for pointer in self.get(begin, f"{count}Q"))

    def replay_order(self, edges, order, extra, priorities, exceptions, lift, bodies=()):
        self.heap_cursor, self.allocations = self.heap_base, {}
        predecessors = tuple(tuple(source for source, successors in enumerate(edges) for target in successors if target == i)
                             for i in range(len(edges)))
        function, blocks = self.prepare_graph(edges, predecessors, order, extra)
        context, register_info, output = (self.reserve(n) for n in (0x480, 0x20, 0x50))
        self.put(context + 0x3E8, "2Q", BUILDER, register_info)
        self.put(register_info + 8, "I", REGISTER_COUNT)
        self.put(function + 0xA0, "Q", context)
        if bodies:
            expressions = tuple(self.reserve(0x20) for _ in blocks)
            for block, expression in zip(blocks, expressions, strict=True):
                self.put(expression, "B3xIQQ", 2, 0, 0, self.get(block + 0x70, "Q")[0])
            for block, rows in zip(blocks, bodies, strict=True):
                self.write_block_code(block, tuple(row._replace(operands=tuple(
                    (kind, expressions[value] if kind == SYMBOL else value) for kind, value in row.operands
                )) for row in rows), 0)
        for block, key, exceptional in zip(blocks, priorities, exceptions, strict=True):
            self.put(block + 0x80, "I", key)
            targets = self.reserve(max(8, len(exceptional) * 8))
            self.put(block + 0x58, "QII", targets, len(exceptional), len(exceptional))
            self.put(targets, f"{len(exceptional)}Q", *(blocks[i] for i in exceptional))
        if not lift:
            assert self.call(TRAVERSE, ((UC_X86_REG_RCX, function), (UC_X86_REG_RDX, output)), count=750_000) == output
            return self.list_blocks(output, blocks)
        holder, module = self.reserve(0x198), self.reserve(8)
        self.put(holder + 0x18, "QII", holder + 0x28, 0, 6)
        self.put(holder + 0x140, "QII", holder + 0x150, 0, 6)
        self.put(self.stack_pointer, "Q", 0)
        for reg, value in ((UC_X86_REG_RSP, self.stack_pointer), (UC_X86_REG_RCX, holder),
                           (UC_X86_REG_RDX, context), (UC_X86_REG_R8, function), (UC_X86_REG_R9, module)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(START_LIFT, AFTER_COPY, count=1_000_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == AFTER_COPY
        assert self.get(holder + 0x188, "2Q") == (module, function)
        mask, count, capacity = self.get(holder + 0x140, "QII")
        assert count == WORD_COUNT <= capacity and self.get(holder + 0x180, "I") == (REGISTER_COUNT,)
        assert self.get(mask, f"{count}Q") == (0,) * count
        return self.list_blocks(holder + 0x18, blocks)


def reference(edges, order, alternate, priorities, exceptions):
    if not order:
        return ()
    roots = [i for i in order if i == order[0] or i in alternate]
    pending = list(reversed(sorted(roots, key=priorities.__getitem__)))
    visited, result = set(), []
    while pending:
        block = pending.pop()
        if block not in visited:
            visited.add(block)
            result.append(block)
            pending.extend(exceptions[block])
            pending.extend(edges[block])
    return tuple(result)


def graphs():
    for mask in range(1 << 9):
        yield tuple(tuple(target for target in range(3) if mask & (1 << (3 * block + target)))
                    for block in range(3))
    yield ()
    yield ((1,), (2,), (3,), (4,), (5,), (6,), (7,), (8,), (9,), ())
    yield ((1, 1, 2), (3,), (1, 4), (), (4,), ())


def compare(probe):
    totals, witnesses = Counter(), []
    for edges in graphs():
        names = tuple(range(len(edges)))
        for order, priority_mode, alternate, exceptional, lift in product(
            tuple(dict.fromkeys((names, names[::-1]))), ("ordered", "tied", "high_first"),
            (False, True), (False, True), (False, True),
        ):
            extra = names[1:] if alternate and len(names) <= 10 else ()
            priorities = names if priority_mode == "ordered" else tuple((0 if priority_mode == "tied" or i else 0x80000000)
                                                                        for i in names)
            exceptions = tuple((len(names) - 1,) if exceptional and i == 0 and len(names) > 1 else () for i in names)
            actual = probe.replay_order(edges, order, extra, priorities, exceptions, lift)
            expected = reference(edges, order, extra, priorities, exceptions)
            assert actual == expected, (edges, order, extra, priorities, exceptions, lift, actual, expected)
            totals.update(cases=1, lift_prefixes=lift, ordered_blocks=len(actual), excluded_blocks=len(names) - len(actual),
                          exception_inputs=exceptional, alternate_entries=len(extra))
            if edges == ((1, 1, 2), (3,), (1, 4), (), (4,), ()) and order == names and not lift and priority_mode == "ordered":
                witnesses.append(dict(extra_entries=extra, exceptional=exceptional, block_order=actual))
    return dict(totals=dict(totals), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLiftOrderProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
