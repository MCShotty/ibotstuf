"""Replay actual iBOT misprediction region paths through single-successor arms."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.mispredict import RegionPaths, follow_linear_region_arms
from .audit_intel_icp_index_vector import HEAP, RSP
from .audit_intel_mispredict_region_entry import (
    CAPACITY, EMPTY_KEY, OWNER, PATH_SCAN, SEEN, MispredictRegionProbe, block, node,
)
from .audit_intel_mispredict_rewrite import FUNCTION
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import map_ranges


ACTIVE, TOMBSTONE = SEEN + 0x40, 0xFFFFFFFFFFFFE000
HEAD, EXIT = 0, 5
RANGES = {
    "walk_conditional_region_arm": (PATH_SCAN, 0x85C5A1),
    "lookup_current_region_node": (0x859FB0, 0x85A034),
    "insert_region_member": (0x85D020, 0x85D0AF),
    "remove_last_active_path_block": (0x85D790, 0x85D7D1),
    "probe_pointer_set": (0x280AB0, 0x280B5E),
    "insert_active_path_block": (0x35FA10, 0x35FB1B),
    "reserve_and_update_set_bucket": (0x352190, 0x35223B),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x85C081, "jne", "0x85c1f8"), (0x85C08F, "cmp", "rbx, r14"),
        (0x85C13A, "je", "0x85c57f"), (0x85C146, "call", "0x85bee0"),
        (0x85C183, "call", "0x85d020"), (0x85C19B, "call", "0x35fa10"),
        (0x85C1A0, "cmp", "dword ptr [rbx + 0x30], 1"), (0x85C1BF, "call", "0x85d6b0"),
        (0x85C1EB, "call", "0x85bfe0"), (0x85C226, "call", "0x85c9b0"),
        (0x85C573, "call", "0x85d790"), (0x85C595, "call", "0x85d6b0"),
        (0x85D7BB, "mov", "qword ptr [rax], 0xffffffffffffe000"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, synthetic_inputs=["decoded head, linear paths, and chosen exit",
                                                "per-instruction suitability, initial active path and membership"])


class MispredictPathProbe(MispredictRegionProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.hook_del(self.callback_hooks[PATH_SCAN])
        shared = {"walk_conditional_region_arm", "lookup_current_region_node", "insert_region_member",
                  "remove_last_active_path_block", "probe_pointer_set", "reserve_and_update_set_bucket"}
        map_ranges(self.machine, image, tuple(span for name, span in RANGES.items() if name not in shared),
                   UC_PROT_READ | UC_PROT_EXEC)
        for name in shared:
            start, end = RANGES[name]
            self.machine.mem_write(start, read_rva(image, start, end - start))
        self.machine.hook_add(UC_HOOK_CODE, self.note_visit, begin=PATH_SCAN, end=PATH_SCAN)

    def note_visit(self, uc, address, size, data):
        owner, current, _, exit_block = self.arguments()
        assert owner == OWNER and exit_block == block(EXIT) and current in self.block_ids
        self.visits.append(self.block_ids[current])

    def note_arm(self, uc, address, size, data):
        owner, child, _, _ = self.arguments()
        assert owner == OWNER and child in self.block_ids
        self.block_checks.append(self.block_ids[child])

    def size_checked_set(self, header):
        table, count, tombstones, capacity = self.get(header, "Q3I")
        assert capacity == CAPACITY
        keys = self.get(table, f"{capacity}Q")
        assert keys.count(TOMBSTONE) == tombstones
        data = {self.block_ids[key] for key in keys if key not in (EMPTY_KEY, TOMBSTONE)}
        assert len(data) == count
        return frozenset(data)

    def prepare_graph(self, starts, following, unsuitable, original_members, original_active):
        self.heap_cursor, self.allocations = HEAP, {}
        self.block_ids = {block(i): i for i in range(EXIT + 1)}
        self.node_ids = {node(i): i for i in range(EXIT + 1)}
        self.instruction_ids = {}
        self.block_checks, self.instruction_checks, self.visits = [], [], []
        self.unsuitable = unsuitable
        self.seed_map(OWNER, tuple((block(i), node(i)) for i in range(EXIT + 1)), 16)
        for offset in (0x18, 0x30):
            self.seed_map(OWNER + offset, (), 16)
        self.seed_map(SEEN, (), 8)
        self.seed_map(OWNER + 0x48, ((block(HEAD), 0),), 32)
        entry = self.map_entries(OWNER + 0x48, 32)[block(HEAD)]
        self.members = entry + 8
        self.seed_map(self.members, tuple((block(i), 0) for i in original_members), 8)
        self.seed_map(ACTIVE, tuple((block(i), 0) for i in original_active), 8)
        storage = self.reserve(CAPACITY * 8)
        self.put(ACTIVE + 0x18, "QII", storage, len(original_active), CAPACITY)
        for i, element in enumerate(original_active):
            self.put(storage + i * 8, "Q", block(element))
        for i in range(EXIT + 1):
            self.machine.mem_write(node(i), bytes(0xC0))
            self.put(node(i), "Q", block(i))
            self.put(node(i) + 0x10, "B", i == HEAD)
            self.put(node(i) + 0x88, "QII", node(i) + 0x98, 0, 2)
            self.put(block(i) + 0x68, "Q", FUNCTION)
            code = self.reserve(64)
            self.put(block(i), "2Q", code, code + 64)
            for j in range(2):
                inst = code + 32 * j
                self.put(inst, "I", 0xB04)
                self.instruction_ids[inst] = i, j
            next_block = following.get(i)
            targets = starts if i == HEAD else (next_block,) if next_block is not None else ()
            edges = self.reserve(8 * len(targets)) if targets else 0
            for j, target in enumerate(targets):
                self.put(edges + 8 * j, "Q", block(target))
            self.put(block(i) + 0x28, "QI", edges, len(targets))

    def follow(self, starts):
        results = []
        for start in reversed(starts):
            self.put(RSP + 0x28, "3Q", block(HEAD), ACTIVE, SEEN)
            result = self.call(PATH_SCAN, ((UC_X86_REG_RCX, OWNER), (UC_X86_REG_RDX, block(start)),
                                          (UC_X86_REG_R8, node(HEAD)), (UC_X86_REG_R9, block(EXIT))),
                               count=50_000)
            accepted = bool(result & 0xFF)
            results.append(accepted)
            if not accepted:
                break
        members = self.size_checked_set(self.members)
        pointer, length = self.get(ACTIVE + 0x18, "QI")
        active = tuple(self.block_ids[key] for key in self.get(pointer, f"{length}Q"))
        assert self.size_checked_set(ACTIVE) == frozenset(active)
        links = []
        incoming = {i: [] for i in range(EXIT + 1)}
        for i in range(EXIT + 1):
            for slot, offset in enumerate((0x70, 0x68)):
                pointer, = self.get(node(i) + offset, "Q")
                if pointer:
                    target = self.node_ids[pointer]
                    links.append((i, slot, target))
                    incoming[target].append(node(i))
        for label, expected in incoming.items():
            pointer, count = self.get(node(label) + 0x88, "QI")
            assert sorted(self.get(pointer, f"{count}Q")) == sorted(expected)
        return RegionPaths(tuple(results), tuple(self.visits), tuple(self.block_checks), members, active, tuple(links))


def compare(image):
    probe = MispredictPathProbe(image)
    digest = hashlib.sha256()
    totals = dict(graphs=0, visits=0, block_checks=0, successful_paths=0, rejected_paths=0,
                  saved_links=0, member_records=0, active_after_rejection=0)
    graphs = ((5, 5, None, None), (3, 4, 5, 5), (3, 4, 4, 5), (2, 3, 4, 5),
              (2, 1, 4, 5), (2, 2, 5, 5), (3, 4, 0, 5), (None, 4, 5, None),
              (4, 3, None, 5), (2, 3, 5, 0))
    for starts, edges, bad, members, active in product(
        ((1, 2), (2, 1), (1, 1), (1, 5)), graphs, ((), (1,), (3,), (2, 4)), ((), (3,), (2, 4)), ((), (4,), (5,)),
    ):
        following = dict(enumerate(edges, 1))
        unsuitable, saved = frozenset(bad), frozenset(members)
        probe.prepare_graph(starts, following, unsuitable, saved, active)
        actual = probe.follow(starts)
        expected = follow_linear_region_arms(HEAD, starts, EXIT, following, unsuitable, saved, active)
        assert actual == expected, (starts, edges, bad, members, active, actual, expected)
        digest.update(json.dumps((*actual[:3], sorted(actual.members), *actual[4:])).encode())
        totals["graphs"] += 1
        totals["visits"] += len(actual.visits)
        totals["block_checks"] += len(actual.checks)
        totals["successful_paths"] += sum(actual.outcomes)
        totals["rejected_paths"] += actual.outcomes.count(False)
        totals["saved_links"] += len(actual.links)
        totals["member_records"] += len(actual.members)
        if not actual.outcomes[-1]:
            totals["active_after_rejection"] += len(actual.active) - len(active)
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
