"""Replay Intel's per-function de-vectorization candidate collection and dominator recording."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_inline_clone_worker import Row
from .audit_intel_mispredict_region_entry import MispredictRegionProbe
from .audit_intel_ntstore_loop import RANGES as POINTER_RANGES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_revector_admission import RevectorAdmissionProbe
from .audit_intel_revector_pass import GET_LOOPS
from .audit_intel_vector_pairs import DEVECTOR, DE_PAIR, OPTIONS, RANGES as PAIR_RANGES
from .audit_intel_x86_shortening import BUILDER, RETURN, map_ranges


COLLECT, AFTER_COLLECT = 0x3912A0, 0x391477
RANGES = {
    "collect_devectorization_candidates": (COLLECT, 0x39148A),
    "select_devector_loop_pair": PAIR_RANGES["select_devector_loop_pair"],
    "find_previously_collected_loop": POINTER_RANGES["find_pointer"],
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x3912E9, "call", "0x299ae0"), (0x3912FD, "mov", "qword ptr [r12 + 8], rax"),
        (0x39130C, "mov", "qword ptr [r14 + 0x38], rax"), (0x39134A, "cmp", "rax, 0x20"),
        (0x39141C, "call", "0x3b8340"), (0x391432, "call", "0x390cc0"),
        (0x3911F4, "call", "0x292080"), (0x391221, "mov", "rdi, qword ptr [rdi + 8]"),
        (0x391235, "add", "rcx, 0x30"), (0x391248, "mov", "qword ptr [rdx], r8"),
        (0x391484, "jb", "0x39295c"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, stop_before_analysis=AFTER_COLLECT,
                fixtures=["decoded basic blocks, loop membership and previously computed dominators", "runtime allocation"])


class DevectorCandidateProbe(RevectorAdmissionProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (GET_LOOPS, GET_LOOPS + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_write(GET_LOOPS, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.provide_analysis, begin=GET_LOOPS, end=GET_LOOPS)
        self.machine.hook_add(UC_HOOK_CODE, self.observe_candidate, begin=DEVECTOR, end=DEVECTOR)
        self.machine.hook_add(UC_HOOK_CODE, self.stop_collection, begin=AFTER_COLLECT, end=AFTER_COLLECT)

    def provide_analysis(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.owner
        assert self.get(self.owner + 0xA8, "2Q") == (self.loop_info, self.tree)

    def observe_candidate(self, uc, address, size, data):
        loop = uc.reg_read(UC_X86_REG_RDX)
        self.attempts.append(self.loop_ids[loop])

    def stop_collection(self, uc, address, size, data):
        uc.emu_stop()

    def add_block(self, rows, samples):
        block = self.reserve(0xD0)
        self.put(block + 0x68, "Q", self.owner)
        self.put(block + 0x98, "Q", samples)
        self.write_block_code(block, rows, 0)
        return block

    def collect(self, groups, rows, order, parents, preallocate):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.stages, self.attempts = [], []
        self.loop_ids = {}
        context, self.owner, state, self.loop_info, self.tree = (self.reserve(n) for n in (0x480, 0x500, 0x50, 0x40, 0x80))
        self.put(context + 0x3E8, "Q", BUILDER)
        self.put(self.owner + 0xA0, "3Q", context, self.loop_info, self.tree)
        vector, scalar, wrong = rows
        blocks = [self.add_block((), 25), self.add_block((), 0)]
        loop_entries = []
        for index, mode in enumerate(groups):
            body = vector, wrong if mode == "unrelated_family" else scalar
            pair = (self.add_block(body[0], 1 if mode == "vector_sampled" else 0),
                    self.add_block(body[1], 29_999 if mode == "below_threshold" else 35_000))
            blocks.extend(pair)
            parent = self.make_loop(pair, tuple(self.make_loop((block,), ()) for block in pair))
            self.loop_ids[parent] = index
            loop_entries.extend((block, 0 if mode == "missing_loop" else parent) for block in pair)
        blocks.append(self.add_block((), 50_000))
        loop_entries.append((blocks[-1], next(iter(self.loop_ids), 0)))
        MispredictRegionProbe.seed_map(self, self.loop_info, tuple(loop_entries), 16)
        nodes = tuple(self.reserve(0x50) for _ in blocks)
        for index, parent in enumerate(parents):
            depth, ancestor = 0, parent
            while ancestor is not None:
                depth += 1
                ancestor = parents[ancestor]
            self.put(nodes[index], "QQI", blocks[index], 0 if parent is None else nodes[parent], depth)
        MispredictRegionProbe.seed_map(self, self.tree + 0x18, tuple(zip(blocks, nodes, strict=True)), 16)
        owned = self.reserve(8 * len(blocks))
        self.put(owned, f"{len(blocks)}Q", *(blocks[index] for index in order))
        self.put(self.owner + 0x3E0, "Q2I", owned, len(blocks), len(blocks))
        if preallocate:
            for offset in (0x18, 0x30):
                previous = self.reserve(16)
                self.put(previous, "2Q", 123, 456)
                self.put(state + offset, "3Q", previous, previous + 16, previous + 16)
        for name, (rva, _, _, default) in OPTIONS.items():
            self.put(rva, "B" if name.endswith("-alo") else "I", default)
        self.put(self.stack_pointer, "Q", RETURN)
        for register, value in ((UC_X86_REG_RSP, self.stack_pointer), (UC_X86_REG_RCX, state), (UC_X86_REG_RDX, self.owner)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(COLLECT, RETURN, count=250_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == AFTER_COLLECT

        def read_vector(slot):
            begin, end, limit = self.get(state + slot, "3Q")
            assert begin <= end <= limit
            return tuple(self.get(address, "Q")[0] for address in range(begin, end, 8))

        return (tuple(self.loop_ids[loop] for loop in read_vector(0x18)),
                tuple(blocks.index(block) for block in read_vector(0x30)))


def compare(image):
    probe = DevectorCandidateProbe(image)
    ymm = tuple(probe.register(f"YMM{i}") for i in (0, 1, 2))
    xmm = tuple(probe.register(f"XMM{i}") for i in (0, 1, 2))
    rows = ((Row("VADDPSYrr", 0x6100, ymm),), (Row("VADDSSrr", 0x6200, xmm),), (Row("VSUBSSrr", 0x6300, xmm),))
    modes = ("eligible", "below_threshold", "vector_sampled", "missing_loop", "unrelated_family")
    total_size = 2 + 2 * 3 + 1
    layouts = (tuple(range(total_size)), tuple(reversed(range(total_size))), (0, 5, 3, 7, 1, 4, 2, 6, 8))
    trees = {
        "shared_entry": ((None, 0, 0, 0, 0, 0, 0, 0, 0), (0, 0, 0)),
        "different_common_dominators": ((None, 0, 0, 0, 1, 1, 5, 5, 0), (0, 1, 5)),
        "one_candidate_dominates_other": ((None, 0, 0, 2, 1, 1, 0, 6, 0), (2, 1, 6)),
    }
    groups = (("eligible",) * 3, *(("eligible", case, "eligible") for case in modes[1:]), modes[1:4])
    totals, examples = Counter(), []
    for combination, order, (tree, (parents, dominators)), preallocate in product(groups, layouts, trees.items(), (False, True)):
        selected, attempts = [], []
        for block in order:
            if not 2 <= block < 8:
                continue
            group = (block - 2) // 2
            mode = combination[group]
            if mode == "missing_loop" or group in selected:
                continue
            attempts.append(group)
            if mode == "eligible":
                selected.append(group)
        dom = tuple(dominators[group] for group in selected)
        actual = probe.collect(combination, rows, order, parents, preallocate)
        assert actual == (tuple(selected), dom) and probe.attempts == attempts, (
            combination, order, tree, preallocate, actual, selected, dom, probe.attempts, attempts)
        assert probe.stages == [DE_PAIR] * len(selected)
        totals.update(functions=1, attempts=len(attempts), matched_loops=len(selected), dominator_records=len(dom),
                      repeated_dominator_records=len(dom) - len(set(dom)), no_candidates=not selected)
        if combination == groups[0] and order == layouts[2] and not preallocate:
            examples.append(dict(tree=tree, owned_order=order, selected=selected, dominators=dom))
    return dict(totals=dict(totals), examples=examples)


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
