"""Replay predicate synthesis and the original conditional-region linearization stage."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.mispredict import (
    BranchPredicate, build_nested_regions, conjoin_region_predicates, linear_region_order, linear_region_predicates,
)
from .audit_intel_icp_index_vector import HEAP
from .audit_intel_mispredict_legality import REGION
from .audit_intel_mispredict_linear_order import CONDITIONS, EPILOGUE, EXTERNAL, PROLOGUE, STAGE, LinearizationProbe
from .audit_intel_mispredict_region_entry import node
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import map_ranges


COMBINE = 0x862C40
INPUTS = REGION + 0x1000
VTABLES = {
    "jcc": (0x1D9F110, (0x2F0A50, 0x8556F0, 0x861F30)),
    "predicate": (0x1D9EF38, (0x2F0A50, 0x8557D0, 0x855900)),
    "group": (0x1D9EF50, (0x855E40, 0x855B40, 0x855CA0)),
}
RANGES = {
    "synthesize_ordered_node_predicates": (CONDITIONS, 0x863452),
    "synthesize_single_node_predicate": (0x862930, COMBINE),
    "combine_with_conjunction": (COMBINE, 0x863076),
    "append_flattened_clones": (0x8621B0, 0x862256),
    "move_expression_vector": (0x862060, 0x8621B0),
    "destroy_owned_vector_tail": (0x861FA0, 0x86205B),
    "move_owned_vector_entries": (0x864280, 0x8642F4),
    "replace_owned_predicate": (0x742620, 0x742651),
    "read_predecessor_predicate": (0x855970, 0x855A3F),
    "reserve_predicate_vector": (0x855A40, 0x855B3A),
    "clone_branch_predicate": (0x861F30, 0x861F9A),
    "clone_parent_predicate": (0x855900, 0x85596A),
    "clone_predicate_group": (0x855CA0, 0x855E3E),
    "destroy_predicate_group": (0x855E40, 0x855E78),
    "destroy_predicate_leaf": (0x2F0A50, 0x2F0A71),
    "destroy_predicate_vector": (0x79B4F0, 0x79B54E),
    "append_owned_entry": (0x36A730, 0x36A804),
    "move_owned_entries": (0x36A390, 0x36A407),
    "allocate_vector_storage": (0x2812A0, 0x2813BF),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for table, methods in VTABLES.values():
        assert struct.unpack("<3Q", read_rva(image, table, 24)) == tuple(base + rva for rva in methods)
    for rva, name in ((0x1EE2DFC, b"Jcc("), (0x1EE2E10, b"PRED("), (0x1EE2144, b"AND"), (0x1EE1D3C, b"NOT")):
        assert read_rva(image, rva, len(name)) == name
    for site, mnemonic, operands in (
        (0x863163, "cmp", "qword ptr [rax], rdi"), (0x8631BF, "cmp", "r9d, 1"),
        (0x8631C3, "jne", "0x863418"), (0x8631DC, "cmp", "r13, qword ptr [r14 + 0x68]"),
        (0x8632E9, "call", "0x855970"), (0x8632F9, "call", "0x862c40"),
        (0x86338D, "call", "qword ptr [rax + 0x10]"), (0x855992, "cmp", "dword ptr [rax + 0x20], 0"),
        (0x862F15, "cmp", "dword ptr [rbp - 0x28], 1"), (0x8621D2, "cmp", "byte ptr [rax + 0x10], cl"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, methods=VTABLES,
                synthetic_inputs=["decoded graph, postdominators, membership and boundary nodes",
                                  "conjunction operands and runtime memory services"])


class PredicateProbe(LinearizationProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.hook_del(self.predicate_hook)
        inherited = {"synthesize_ordered_node_predicates", "synthesize_single_node_predicate",
                     "combine_with_conjunction", "append_flattened_clones", "move_expression_vector",
                     "destroy_owned_vector_tail", "append_owned_entry", "move_owned_entries", "allocate_vector_storage"}
        new_code = tuple(span for name, span in RANGES.items() if name not in inherited)
        map_ranges(self.machine, image, new_code, UC_PROT_READ | UC_PROT_EXEC)
        for name in inherited:
            start, end = RANGES[name]
            self.machine.mem_write(start, read_rva(image, start, end - start))
        map_ranges(self.machine, image, tuple((table, table + 24) for table, _ in VTABLES.values()), UC_PROT_READ)
        for table, methods in VTABLES.values():
            self.put(table, "3Q", *methods)
        self.machine.hook_add(UC_HOOK_CODE, self.record_order, begin=CONDITIONS, end=CONDITIONS)

    def record_order(self, uc, address, size, data):
        context, region, _, _ = self.arguments()
        stage_region, vector = self.get(context, "2Q")
        assert region == stage_region == REGION
        pointer, count = self.get(vector, "QI")
        self.order = tuple(self.node_ids[address] for address in self.get(pointer, f"{count}Q"))

    def read_predicate(self, pointer, owned):
        assert pointer not in owned
        owned.add(pointer)
        table, kind = self.get(pointer, "QB")
        if kind < 2:
            operator = ("jcc", "predicate")[kind]
            assert table == VTABLES[operator][0] and self.allocations[pointer] == 0x18
            source, = self.get(pointer + 0x10, "Q")
            return BranchPredicate(operator, self.node_ids[source])
        assert kind == 2 and table == VTABLES["group"][0] and self.allocations[pointer] == 0x38
        is_conjunction, vector, count, capacity = self.get(pointer + 0x10, "B7xQII")
        assert is_conjunction in (0, 1) and count <= capacity
        if vector != pointer + 0x28:
            assert self.allocations[vector] >= count * 8 and vector not in owned
            owned.add(vector)
        entries = tuple(self.read_predicate(child, owned) for child in self.get(vector, f"{count}Q"))
        return BranchPredicate("and" if is_conjunction else "not", terms=entries)

    def seed_predicate(self, predicate):
        if predicate.operator in ("jcc", "predicate"):
            pointer = self.reserve(0x18)
            self.put(pointer, "QB7xQ", VTABLES[predicate.operator][0], int(predicate.operator == "predicate"),
                     node(predicate.source))
            return pointer
        entries = tuple(self.seed_predicate(child) for child in predicate.terms)
        pointer = self.reserve(0x38)
        vector = pointer + 0x28 if len(entries) <= 2 else self.reserve(len(entries) * 8)
        self.put(pointer, "QB7xB7xQII", VTABLES["group"][0], 2, int(predicate.operator == "and"),
                 vector, len(entries), max(len(entries), 2))
        self.put(vector, f"{len(entries)}Q", *entries)
        return pointer

    def combine(self, left, right):
        self.heap_cursor, self.allocations = HEAP, {}
        self.node_ids = {node(i): i for i in range(6)}
        self.put(INPUTS, "3Q", 0, self.seed_predicate(left), self.seed_predicate(right))
        result = self.call(COMBINE, ((UC_X86_REG_RCX, INPUTS), (UC_X86_REG_RDX, INPUTS + 8),
                                     (UC_X86_REG_R8, INPUTS + 16)), count=40_000)
        assert result == INPUTS
        owned = set()
        output = self.read_predicate(self.get(INPUTS, "Q")[0], owned)
        assert self.allocations.keys() == owned
        return output

    def synthesize(self):
        initial = set(self.allocations)
        self.order = None
        result = self.call(STAGE, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, REGION)), count=75_000)
        assert self.order is not None and result in (0, 1)
        owned, assignments = set(), []
        for label in (0, *self.order):
            predicate, = self.get(node(label) + 0xA8, "Q")
            if predicate:
                assignments.append((label, self.read_predicate(predicate, owned)))
        assert initial.isdisjoint(owned) and self.allocations.keys() == initial | owned
        address = node(0)
        chain = [0]
        while following := self.get(address + 0x80, "Q")[0]:
            assert self.get(following + 0x78, "Q") == (address,)
            label = self.node_ids[following]
            assert label not in chain
            chain.append(label)
            address = following
        return bool(result), self.order, tuple(assignments), tuple(chain)


def compare(image):
    probe = PredicateProbe(image)
    shapes = (
        (((1, 1), ()), {0: 1}),
        (((1, 2), (2,), ()), {0: 2}),
        (((1, 2), (3,), (3,), ()), {0: 3}),
        (((1, 2), (3,), (1,), ()), {0: 3}),
        (((1, 2), (3,), (3,), (4,), ()), {0: 4}),
        (((1, 2), (6,), (3, 4), (5,), (5,), (6,), ()), {0: 6, 2: 5}),
        (((1, 2), (6,), (3, 4), (6,), (6,), (), ()), {0: 6, 2: 6}),
        (((1, 2), (3, 4), (4, 5), (6,), (6,), (6,), ()), {0: 6, 1: 6, 2: 6}),
        (((1, 5), (2,), (3,), (4,), (10,), (6,), (7,), (8,), (9,), (10,), ()), {0: 10}),
    )
    digest = hashlib.sha256()
    totals = dict(graphs=0, accepted=0, rejected=0, partial_rejections=0, assigned_predicates=0,
                  conjunctions=0, flattened_terms=0, expanded_conjunctions=0)
    for (adjacency, postdom), reverse, external, exclude_head, shift in product(
        shapes, (False, True), (False, True), (False, True), (0, 5),
    ):
        graph = {label: targets[::-1] if reverse else targets for label, targets in enumerate(adjacency)}
        conditions = {label: (label + shift) % 16 for label in postdom}
        exit_block = postdom[0]
        regions = build_nested_regions(0, graph, postdom, conditions, frozenset())
        assert regions.admitted
        probe.prepare_nested(graph, postdom, conditions, frozenset())
        assert probe.nested() == regions
        members = (*dict(regions.members)[0], exit_block)
        if not exclude_head:
            members = (0, *members)
        probe.prepare_ordering(0, exit_block, members, external)
        external_edges = tuple((EXTERNAL, 0, node_id) for node_id in members) if external else ()
        links = (*regions.links, *external_edges)
        order = linear_region_order(0, exit_block, links, members)
        accepted, assignments = linear_region_predicates(0, order, links, members, conditions)
        chain = (0, probe.node_ids[PROLOGUE], *order, probe.node_ids[EPILOGUE], exit_block) if accepted else (0,)
        actual = probe.synthesize()
        assert actual == (accepted, order, assignments, chain), (graph, members, external, actual, accepted, assignments)
        digest.update(json.dumps(actual).encode())
        totals["graphs"] += 1
        totals["accepted" if accepted else "rejected"] += 1
        totals["partial_rejections"] += not accepted and len(assignments) > 1
        totals["assigned_predicates"] += len(assignments)

    unconditional = BranchPredicate("and")
    leaves = tuple(BranchPredicate("jcc" if i % 2 else "predicate", i) for i in range(6))
    negated = BranchPredicate("not", terms=(leaves[1],))
    operands = (unconditional, *leaves[:2], negated, BranchPredicate("and", terms=leaves),
                BranchPredicate("and", terms=(unconditional, negated, BranchPredicate("and", terms=leaves[:4]))),
                BranchPredicate("not", terms=(BranchPredicate("and", terms=leaves[2:]),)))
    for left, right in product(operands, repeat=2):
        actual = probe.combine(left, right)
        assert actual == conjoin_region_predicates(left, right), (left, right, actual)
        digest.update(json.dumps(actual).encode())
        totals["conjunctions"] += 1
        count = len(actual.terms) if actual.operator == "and" else 1
        totals["flattened_terms"] += count
        totals["expanded_conjunctions"] += count > 2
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
