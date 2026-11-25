"""Replay native nested conditional regions and their continuation at each exit."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP

from ibot.reference.mispredict import NestedRegions, build_nested_regions
from .audit_intel_icp_index_vector import HEAP, IMMEDIATE, SYMBOL
from .audit_intel_mispredict_arm_paths import MispredictPathProbe
from .audit_intel_mispredict_region_entry import EMPTY_KEY, ENTRY, OWNER, PATH_SCAN, POSTDOM, SEEN, block, node
from .audit_intel_mispredict_rewrite import FUNCTION
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import map_ranges


HEAD, ALLOCATE_SET = 0, 0x281280
RANGES = {
    "expand_nested_region_and_resume_at_its_exit": (0x85C21E, 0x85C570),
    "iterate_nested_region_members": (0x36B460, 0x36B4C4),
    "rewire_nested_region_links": (0x85D6B0, 0x85D78B),
    "allocate_and_rebuild_member_set": (0x27EB50, 0x27ED0D),
    "member_set_allocator_boundary": (ALLOCATE_SET, 0x281285),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x85C226, "call", "0x85c9b0"), (0x85C261, "call", "0x36b460"),
        (0x85C47D, "call", "0x35fa10"), (0x85C4E5, "call", "0x85d6b0"),
        (0x85C4F2, "xor", "r8d, r8d"), (0x85C500, "mov", "rdx, qword ptr [rdi + 8]"),
        (0x85C513, "call", "0x85bfe0"), (0x85C549, "call", "0x280ab0"),
        (0x27EB99, "mov", "ecx, 0x40"), (0x27EBBD, "call", "0x281280"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, synthetic_inputs=["decoded graph and postdominator records",
                                                "instruction suitability and runtime allocation"])


class NestedRegionProbe(MispredictPathProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (RANGES["allocate_and_rebuild_member_set"],), UC_PROT_READ | UC_PROT_EXEC)
        start, end = RANGES["iterate_nested_region_members"]
        self.machine.mem_write(start, read_rva(image, start, end - start))
        self.machine.mem_write(ALLOCATE_SET, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.allocate_set, begin=ALLOCATE_SET, end=ALLOCATE_SET)
        self.machine.hook_add(UC_HOOK_CODE, self.note_region, begin=ENTRY, end=ENTRY)

    def allocate_set(self, uc, address, size, data):
        length, alignment, _, _ = self.arguments()
        assert length >= 64 * 8 and length < 0x1000 and length % 8 == 0 and alignment == 8
        self.allocate(uc, address, size, data)

    def free_vector(self, uc, address, size, data):
        pointer, _, _, _ = self.arguments()
        if pointer:
            self.release(uc, address, size, data)

    def note_region(self, uc, address, size, data):
        owner, head, seen, _ = self.arguments()
        assert owner == OWNER and seen == SEEN and head in self.block_ids
        self.regions.append(self.block_ids[head])

    def note_visit(self, uc, address, size, data):
        owner, current, _, exit_block = self.arguments()
        head, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x28, "Q")
        assert owner == OWNER and exit_block == block(self.postdominators[self.block_ids[head]])
        self.visits.append((self.block_ids[head], self.block_ids[current]))

    def prepare_nested(self, graph, postdominators, conditions, unsuitable):
        self.heap_cursor, self.allocations = HEAP, {}
        self.block_ids = {block(label): label for label in graph}
        self.node_ids = {node(label): label for label in graph}
        self.postdominators, self.unsuitable = postdominators, unsuitable
        self.instruction_ids = {}
        self.block_checks, self.instruction_checks, self.regions, self.visits = [], [], [], []
        self.seed_map(OWNER, tuple((block(i), node(i)) for i in graph), 16)
        self.seed_map(OWNER + 0x18, (), 16)
        self.seed_map(OWNER + 0x30, (), 16)
        self.seed_map(OWNER + 0x48, tuple((block(i), 0) for i in conditions), 32)
        self.seed_map(SEEN, (), 8)
        postdom_entries = []
        for label, targets in graph.items():
            start = self.reserve(64)
            self.put(block(label), "2Q", start, start + 64)
            self.put(block(label) + 0x68, "Q", FUNCTION)
            self.put_instruction(start, start + 0x20, 0xB04, 0, label * 16 + 1, ())
            if label in conditions:
                ops = self.reserve(32)
                self.put_instruction(start + 0x20, ops, 0x797, 0, label * 16 + 2,
                                     ((SYMBOL, 0), (IMMEDIATE, conditions[label])))
            else:
                self.put_instruction(start + 0x20, start + 0x40, 0xB04, 0, label * 16 + 2, ())
            self.instruction_ids[start], self.instruction_ids[start + 0x20] = (label, 0), (label, 1)
            edges = self.reserve(8 * len(targets)) if targets else 0
            for j, target in enumerate(targets):
                self.put(edges + j * 8, "Q", block(target))
            self.put(block(label) + 0x28, "QI", edges, len(targets))
            self.machine.mem_write(node(label), bytes(0xC0))
            postdom = block(postdominators[label]) if label in postdominators else 0
            self.put(node(label), "2QB", block(label), postdom, label in conditions and len(targets) == 2)
            self.put(node(label) + 0x14, "I", 0xFE)
            self.put(node(label) + 0x88, "QII", node(label) + 0x98, 0, 2)
            if label in conditions:
                record = self.reserve(32)
                self.put(record, "3Q", block(label), record + 16, postdom)
                postdom_entries.append((block(label), record))
        self.seed_map(POSTDOM + 0x30, tuple(postdom_entries), 16)

    def nested(self):
        result = self.call(ENTRY, ((UC_X86_REG_RCX, OWNER), (UC_X86_REG_RDX, block(HEAD)), (UC_X86_REG_R8, SEEN)),
                           count=150_000)
        assert result in (0, node(HEAD))
        decision_cells = self.map_entries(OWNER + 0x30, 16)
        decisions = {self.block_ids[pointer]: bool(self.get(cell + 8, "B")[0])
                     for pointer, cell in decision_cells.items()}
        seen = self.map_entries(SEEN, 8)
        members = []
        for key, cell in self.map_entries(OWNER + 0x48, 32).items():
            if key in seen:
                table, count, tombstones, capacity = self.get(cell + 8, "Q3I")
                keys = self.get(table, f"{capacity}Q") if capacity else ()
                assert not tombstones and count == sum(key != EMPTY_KEY for key in keys)
                members.append((self.block_ids[key], tuple(sorted(self.block_ids[k] for k in keys if k != EMPTY_KEY))))
        conditions = []
        links = []
        incoming = {label: [] for label in self.node_ids.values()}
        for address, label in self.node_ids.items():
            value, = self.get(address + 0x14, "I")
            if value != 0xFE:
                conditions.append((label, value))
            for slot, offset in enumerate((0x70, 0x68)):
                target, = self.get(address + offset, "Q")
                if target:
                    destination = self.node_ids[target]
                    links.append((label, slot, destination))
                    incoming[destination].append(address)
        for label, expected in incoming.items():
            pointer, count = self.get(node(label) + 0x88, "QI")
            assert sorted(self.get(pointer, f"{count}Q")) == sorted(expected)
        return NestedRegions(bool(result), tuple(self.regions), tuple(self.visits), tuple(sorted(decisions.items())),
                             tuple(sorted(members)), tuple(sorted(conditions)), tuple(sorted(links)))


def compare(image):
    probe = NestedRegionProbe(image)
    digest = hashlib.sha256()
    shapes = (
        (((1, 2), (8,), (3, 4), (5,), (5,), (8,), (), (), ()), {0: 8, 2: 5}),
        (((1, 2), (8,), (5, 4), (), (5,), (8,), (), (), ()), {0: 8, 2: 5}),
        (((1, 2), (8,), (3, 4), (8,), (8,), (), (), (), ()), {0: 8, 2: 8}),
        (((1, 2), (3,), (3,), (4, 5), (6,), (6,), (), (), ()), {0: 3, 3: 6}),
        (((1, 2), (8,), (3, 4), (5,), (5,), (6, 7), (8,), (8,), ()), {0: 8, 2: 5, 5: 8}),
        (((1, 2), (3, 4), (4, 5), (6,), (6,), (6,), (), (), ()), {0: 6, 1: 6, 2: 6}),
        (((1, 2), (8,), (3, 4), (5,), (5,), (8,), (), (), ()), {0: 8}),
        (((1, 2), (8,), (3, 4), (3,), (5,), (8,), (), (), ()), {0: 8, 2: 5}),
    )
    totals = dict(graphs=0, accepted=0, region_entries=0, nested_entries=0, path_visits=0,
                  original_conditions=0, member_rows=0, observed_links=0)
    for (adjacency, postdom), reverse, bad, shift in product(
        shapes, (False, True), ((), (1,), (2,), (3,), (4,), (5,), (6,), (7,), (1, 4)), (0, 3),
    ):
        graph = {label: targets[::-1] if reverse else targets for label, targets in enumerate(adjacency)}
        conditions = {label: (label * 7 + shift) % 16 for label, targets in graph.items() if len(targets) == 2}
        unsuitable = frozenset(bad)
        probe.prepare_nested(graph, postdom, conditions, unsuitable)
        actual = probe.nested()
        expected = build_nested_regions(HEAD, graph, postdom, conditions, unsuitable)
        assert actual == expected, (graph, postdom, conditions, unsuitable, actual, expected)
        digest.update(json.dumps(actual).encode())
        totals["graphs"] += 1
        totals["accepted"] += actual.admitted
        totals["region_entries"] += len(actual.entries)
        totals["nested_entries"] += sum(entry != HEAD for entry in actual.entries)
        totals["path_visits"] += len(actual.visits)
        totals["original_conditions"] += len(actual.conditions)
        totals["member_rows"] += sum(len(nodes) for _, nodes in actual.members)
        totals["observed_links"] += len(actual.links)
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
