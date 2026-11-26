"""Replay the native callee block pruning and call indexing used in false-dependency regions."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX

from ibot.reference.false_dependencies import DEFAULT_OPTIONS, false_dependency_callee_blocks, false_dependency_instruction_ordinals
from ibot.reference.x86_shortening import Instruction
from .audit_intel_false_dep_callee_admission import (
    CALLEE, CONTEXT as SYMBOL_CONTEXT, EMPTY_KEYS, ENTRY_LABEL, EXPRESSION, EXTRA, LOCK, METHODS, RANGES as CALLEE_RANGES,
    UNLOCK, CalleeAdmissionProbe,
)
from .audit_intel_false_dep_instruction_index import ANCHOR
from .audit_intel_false_dep_region_graph import ADMISSION, RegionGraphProbe
from .audit_intel_false_dep_register_reads import CONTEXT
from .audit_intel_false_dep_stack_flow import BLOCK_LIST, CALLEE_LIST, BlockSpec, block_pointer
from .audit_intel_false_dep_stack_offsets import REGION
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import BUILDER, map_ranges


POSTDOM_REQUEST, POSTDOM_READY = 0x37726C, 0x377271
POSTDOM, POSITIONS, POSITION_ROWS, SENTINEL, MASKS = (ADMISSION + offset for offset in (0x200, 0x300, 0x400, 0x600, 0x700))
POSTDOM_TAG = 0x76
RANGES = {
    "get_postdominator_analysis": (0x823530, 0x82360E),
    "read_postdominator_annotation": (0x335250, 0x335341),
    "find_annotation_tag": (0x310A10, 0x310A6D),
    "find_callsite_index": (0x2800A0, 0x280170),
    "grow_callsite_index": (0x27B000, 0x27B1E0),
    "postdominator_prune_and_scan_callee": (0x3771AF, 0x377661),
    "index_admitted_call": (0x37779B, 0x377996),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(instructions[0x377463], 1)) == b"PostDominatorAnalysis"
    for site, mnemonic, operands in (
        (POSTDOM_REQUEST, "call", "0x823530"), (0x3774B1, "call", "0x335250"), (0x3774B6, "mov", "r8d, dword ptr [r12 + 0x18]"),
        (0x3774D6, "bt", "rax, rdx"), (0x377512, "mov", "qword ptr [rax], 0xffffffffffffe000"),
        (0x377634, "call", "qword ptr [rax + 0xe0]"), (0x37763C, "jne", "0x377828"),
        (0x3777EF, "call", "0x2800a0"), (0x37795C, "mov", "qword ptr [rdx], r14"), (0x37795F, "mov", "qword ptr [rdx + 8], r15"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, synthetic_inputs=["decoded caller and callee layouts with symbol resolution", "cached postdominator masks",
                                                 "runtime allocation, synchronization and byte copy"])


class CalleeGraphProbe(RegionGraphProbe):
    seed_symbols = CalleeAdmissionProbe.seed_symbols
    lock = CalleeAdmissionProbe.lock
    unlock = CalleeAdmissionProbe.unlock

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*CALLEE_RANGES.values(), *RANGES.values(), (LOCK, UNLOCK + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(SYMBOL_CONTEXT + 0x3E8, "Q", BUILDER)
        for table, slot, target in METHODS:
            self.put(table + slot, "Q", target)
        for address, callback in ((LOCK, self.lock), (UNLOCK, self.unlock)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        for address, callback in ((POSTDOM_REQUEST, self.attach_cached_analysis), (POSTDOM_READY, self.detach_cached_analysis)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def attach_cached_analysis(self, uc, address, size, data):
        self.cache_owner = uc.reg_read(UC_X86_REG_RCX) + 0x48
        assert self.get(self.cache_owner, "Q") == (0,)
        self.put(self.cache_owner, "Q", POSTDOM)
        self.requests += 1

    def detach_cached_analysis(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RAX) == POSTDOM
        self.put(self.cache_owner, "Q", 0)

    def seed_postdominators(self, graph, rows, callees, masks):
        self.machine.mem_write(POSTDOM, bytes(0x100))
        self.put(POSTDOM + 8, "IB", POSTDOM_TAG, 1)
        self.put(POSTDOM + 0x10, "Q", SYMBOL_CONTEXT)
        self.put(POSTDOM + 0xA8, "Q", SENTINEL)
        self.put(POSTDOM + 0xB8, "Q", POSITIONS)
        self.put(POSTDOM + 0xD0, "Q", 15)
        for index in range(16):
            self.put(POSITIONS + 16 * index, "2Q", SENTINEL, SENTINEL)
        bits = {block: (0, 63, 64, 115)[i] for i, block in enumerate(callees)}
        terminals = {i: self.storage[block_pointer(i)] + 32 * (len(graph[i].instructions) - 1) for i in callees}
        slots = {}
        for offset, index in enumerate(callees):
            location = terminals[index]
            digest = 0xCBF29CE484222325
            for byte in struct.pack("<Q", location):
                digest = ((digest ^ byte) * 0x100000001B3) & ((1 << 64) - 1)
            node = POSITION_ROWS + offset * 0x30
            self.put(node + 0x10, "QI", location, bits[index])
            slots.setdefault(digest & 15, []).append(node)
        for slot, nodes in slots.items():
            self.put(POSITIONS + 16 * slot, "2Q", nodes[-1], nodes[0])
            for left, right in zip(nodes, (*nodes[1:], SENTINEL), strict=True):
                self.put(left + 8, "Q", right)
        for offset, block in enumerate(callees if masks else ()):
            payload = MASKS + 0x80 * offset
            data = payload + 0x40
            mask = sum(1 << bits[exit_block] for exit_block, selected in masks.items() if block in selected)
            self.put(payload + 8, "Q2I", data, 2, 2)
            self.put(data, "2Q", mask & ((1 << 64) - 1), mask >> 64)
            row = rows[graph[block].instructions[-1]]
            operands = (*row.operands, (MARKER, 0), (IMMEDIATE, (POSTDOM_TAG << 56) | payload))
            storage = self.reserve(16 * len(operands))
            self.put_instruction(terminals[block], storage, self.opcodes[row.opcode], row.flags, row.location, operands)
        return terminals

    def construct_callee(self, graph, rows, counts, masks, resolved, *, no_recovery=False, spare=2):
        root, callees = (0, 1), tuple(range(2, len(graph)))
        self.prepare_region(graph, rows, counts, root, DEFAULT_OPTIONS.min_execution_count, no_recovery, spare)
        self.put(ADMISSION, "Q", SYMBOL_CONTEXT)
        self.put(REGION + 0x28, "Q", BLOCK_LIST + len(root) * 8)
        self.seed_symbols(resolved, False, False)
        self.put(CALLEE + 0xA0, "2Q", CONTEXT, EXTRA)
        self.put(EXTRA + 0x18, "2Q", EXTRA + 0x40, EXTRA + 0x40)
        self.put(CALLEE + 0x3E0, "Q2I", CALLEE_LIST, len(callees), len(callees))
        for offset, index in enumerate(callees):
            block = block_pointer(index)
            self.put(CALLEE_LIST + offset * 8, "Q", block)
            self.put(block + 0x68, "2Q", CALLEE, ENTRY_LABEL if offset == 0 else 0)
        self.locked, self.lookups, self.requests = False, 0, 0
        terminals = self.seed_postdominators(graph, rows, callees, masks)
        state = self.cache_region()
        assert not self.locked
        if state is None:
            return None
        owned = self.block_set(state + 8)
        markers = self.block_set(state + 0x20)
        call_index = next(i for i, name in enumerate(graph[0].instructions) if rows[name].opcode == "CALL64pcrel32")
        callsite = self.storage[block_pointer(0)] + 32 * call_index
        expected_callees = int(bool(counts[0]))
        table, length, deleted, capacity = self.get(state + 0x38, "Q3I")
        callee_rows = [row for i in range(capacity) if self.get(row := table + 72 * i, "Q")[0] not in EMPTY_KEYS]
        assert len(callee_rows) == length == expected_callees and deleted == 0
        returns, exits = set(), frozenset()
        if callee_rows:
            record, = callee_rows
            assert self.get(record, "3Q") == (CALLEE, block_pointer(0), callsite)
            returns = self.read_position_set(record + 0x18)
            exits = self.block_set(record + 0x30)
        table, length, deleted, capacity = self.get(state + 0x50, "Q3I")
        calls = {pc: callee for i in range(capacity) if (pc := self.get(table + 16 * i, "Q")[0]) not in EMPTY_KEYS
                 for callee in self.get(table + 16 * i + 8, "Q")}
        assert length == expected_callees and deleted == 0 and calls == ({callsite: CALLEE} if expected_callees else {})
        indexes = self.copy_and_index_region(state)
        return owned, markers, returns, exits, indexes, terminals


def compare(image):
    probe = CalleeGraphProbe(image)
    digest = hashlib.sha256()
    totals = Counter(cases=0, cached_regions=0, with_callee=0, removed_blocks=0, rejected_nested_call=0, indexes=0, postdominator_requests=0)
    rows = {"call": Instruction("CALL64pcrel32", 0, 0, ((SYMBOL, EXPRESSION),)), "nop": Instruction("NOOP", 0, 0, ()),
            "ret": Instruction("RET64", 0, 0, ())}
    fixtures = (
        (False, None, None), (False, 2, None), (True, None, None), (True, 2, None), (True, None, 4), (True, None, 5),
    )
    mask_options = (({4}, {5}), ({2, 4}, {5}), ({3, 4}, {5}), ({4}, {4}), (set(), set()), ({2, 3, 4, 5}, {2, 3, 4, 5}))
    for (nonreturning, body_call, exit_call), bitmaps, count, resolved in product(fixtures, mask_options, (0, 12000), (False, True)):
        names = {i: "call" if i in (body_call, exit_call) else "nop" for i in range(2, 6)}
        graph = (BlockSpec(("call",), (1,)), BlockSpec(("nop",), (0,)),
                 BlockSpec((names[2],), (3, 4, 5) if nonreturning else (3,), False), BlockSpec(("ret",), (), False))
        if nonreturning:
            graph += (BlockSpec((names[4],), (), False), BlockSpec((names[5],), (), False))
        masks = dict(zip((4, 5), bitmaps, strict=True)) if nonreturning else {}
        callees = set(range(2, len(graph)))
        allowed, retained = false_dependency_callee_blocks(callees, masks.values(), {i for i in (body_call, exit_call) if i is not None})
        counts = (count, 12000, *(12000 for _ in callees))
        actual = probe.construct_callee(graph, rows, counts, masks, resolved)
        admit_callee = bool(count and resolved)
        valid = not count or (resolved and allowed)
        assert (actual is not None) == valid, (nonreturning, body_call, exit_call, masks, count, resolved, actual)
        assert probe.lookups == int(bool(count)) and probe.requests == int(admit_callee)
        if actual is not None:
            owned, markers, returns, exits, indexes, terminals = actual
            assert owned == frozenset(map(block_pointer, {0, 1} | (retained if count else set())))
            assert markers == {block_pointer(1)}
            assert returns == ({(block_pointer(3), terminals[3])} if count else set())
            assert exits == (frozenset(map(block_pointer, masks)) if count else frozenset())
            layout = tuple((probe.storage[block_pointer(i)],) for i in (0, 1))
            called = (tuple((probe.storage[block_pointer(i)],) for i in sorted(callees)),) if count else ()
            assert indexes == false_dependency_instruction_ordinals(ANCHOR, layout, called)
            totals["cached_regions"] += 1
            totals["with_callee"] += admit_callee
            totals["removed_blocks"] += len(callees - retained) if admit_callee else 0
            totals["indexes"] += len(indexes) - 1
        totals["cases"] += 1
        totals["rejected_nested_call"] += admit_callee and not allowed
        totals["postdominator_requests"] += probe.requests
        digest.update(json.dumps((nonreturning, body_call, exit_call, [sorted(mask) for mask in bitmaps], count,
                                  resolved, valid, sorted(retained), probe.requests)).encode())
    return dict(**totals, result_sha256=digest.hexdigest())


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
