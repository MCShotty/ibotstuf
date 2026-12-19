"""Exercise both native register searches and record what Intel writes when an interference graph exhausts a class."""

import argparse
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_register_coloring import allocate_register_groups
from ibot.reference.vector_register_interference import initial_register_constraints, small_register_order
from .audit_intel_compiled_sibling_loads import CompiledSiblings, MODES, SOURCE
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vector_register_coloring import ALLOCATE, COMMIT, NORMALIZED, START_VALUE, tree_nodes
from .audit_intel_vector_register_interference import class_tables
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import MASK64
from .llvm19_mc import build_encoder


NEIGHBOR, FREE_SLOT, STORE_GROUP = 0x851544, 0x8515A9, 0x8515B9
RANGES = {"select_class_from_first_virtual": (0x850E5A, 0x850E85),
          "compare_neighbor_record": (NEIGHBOR, 0x851551),
          "store_group_and_grow_extent": (FREE_SLOT, 0x8515CF), "advance_on_occupied_slot": (0x851667, 0x851673)}


def put_tree(probe, storage, keys, *, stride=0x30):
    head = probe.reserve(stride * (len(keys) + 1))
    put_address_tree(probe, head, [(k, 0) for k in keys], stride=stride)
    probe.put(storage, "2Q", head, len(keys))
    return tree_nodes(probe, storage)


class NativeAssignment:
    def __init__(self, probe, real_state):
        self.p = probe
        self.function, = probe.get(real_state + 8, "Q")
        self.classes = tuple(tuple(probe.roots[r] for r in group) for group in class_tables(probe.image))
        self.events = {}
        for pc in (START_VALUE, *NORMALIZED, *COMMIT, NEIGHBOR, FREE_SLOT, STORE_GROUP):
            probe.machine.hook_add(UC_HOOK_CODE, self.observe, begin=pc, end=pc)

    def observe(self, machine, pc, size, data):
        p, r = self.p, machine.reg_read
        if pc == START_VALUE:
            virtual, = p.get(r(reg.UC_X86_REG_RBX) + 0x20, "Q")
            self.current = self.events[virtual] = dict(scans=[], neighbors=[], commit=None, free=None, stored=None)
        elif pc in NORMALIZED:
            scan, _ = NORMALIZED[pc]
            self.current["scans"].append((scan, r(reg.UC_X86_REG_RAX) & 0xFFFF))
        elif pc in COMMIT:
            self.current["commit"] = (COMMIT[pc], r(reg.UC_X86_REG_R15))
        elif pc == NEIGHBOR:
            neighbor = r(reg.UC_X86_REG_R14)
            assert self.nodes[neighbor] == r(reg.UC_X86_REG_RCX)
            stored, = p.get(self.nodes[neighbor] + 0x88, "Q")
            self.current["neighbors"].append((r(reg.UC_X86_REG_R15), neighbor, stored))
        elif pc == FREE_SLOT:
            self.current["free"] = r(reg.UC_X86_REG_R15)
        else:
            self.current["stored"] = r(reg.UC_X86_REG_R12)

    def check(self, groups, constraints):
        p = self.p
        self.events = {}
        predicted = allocate_register_groups(groups, self.classes, constraints)
        state = p.reserve(0xA0)
        p.put(state + 8, "Q", self.function)
        put_tree(p, state + 0x48, ())
        put_tree(p, state + 0x58, ())
        self.nodes = put_tree(p, state + 0x10, constraints.keys(), stride=0x90)
        for v, node in self.nodes.items():
            c = constraints[v]
            for offset, keys in ((0x70, c.first_exclusions), (0x50, c.second_exclusions), (0x60, c.neighbors)):
                put_tree(p, node + offset, keys)
            p.put(node + 0x80, "2Q", MASK64, MASK64)
        vector = p.reserve(24)
        entries = p.reserve(24 * len(groups))
        p.put(vector, "3Q", entries, entries + 24 * len(groups), entries + 24 * len(groups))
        for i, group in enumerate(groups):
            data = p.reserve(8 * len(group)) if group else 0
            if group:
                p.put(data, f"{len(group)}Q", *group)
            p.put(entries + i * 24, "3Q", data, data + 8 * len(group), data + 8 * len(group))
        p.call(ALLOCATE, ((reg.UC_X86_REG_RCX, state), (reg.UC_X86_REG_RDX, vector)), count=3_000_000)
        assert list(self.events) == [v for group in groups for v in group]
        assert p.get(state + 0x40, "Q") == (predicted.spill_group_count,)
        committed = [set(), set()]
        written, spills = {}, []
        for group_index, group in enumerate(groups):
            if not group:
                continue
            kind = int(bool(group[0] & 3))
            candidates = self.classes[kind]
            for v in group:
                e = self.events[v]
                choice = predicted.choices.get(v)
                full = [(n, r) for n in (1, 2) for r in candidates]
                if choice is not None:
                    pair = choice.search_pass, choice.physical
                    assert e["commit"] == pair and e["scans"] == full[:full.index(pair) + 1]
                    assert e["neighbors"] == [] and e["free"] is None and e["stored"] is None
                    assert p.get(self.nodes[v] + 0x80, "2Q") == (choice.physical, MASK64)
                    committed[kind].add(choice.physical)
                    continue
                spill = predicted.spills[v]
                assert e["commit"] is None and e["scans"] == full
                neighbors = []
                for candidate in range(spill.first_unused_neighbor_slot + 1):
                    for neighbor in sorted(constraints[v].neighbors):
                        previous = written.get(neighbor, MASK64)
                        neighbors.append((candidate, neighbor, previous))
                        if previous == candidate:
                            break
                assert e["neighbors"] == neighbors
                assert e["free"] == spill.first_unused_neighbor_slot and e["stored"] == spill.stored_group == group_index
                assert p.get(self.nodes[v] + 0x80, "2Q") == (MASK64, group_index)
                written[v] = group_index
                spills.append(dict(virtual=v, first_free=e["free"], stored_group=e["stored"], neighbor_comparisons=len(neighbors)))
        assert [set(tree_nodes(p, state + offset)) for offset in (0x48, 0x58)] == committed
        return dict(group_sizes=[len(g) for g in groups], physical_assignments=len(predicted.choices),
                    first_search=sum(c.search_pass == 1 for c in predicted.choices.values()),
                    second_search=sum(c.search_pass == 2 for c in predicted.choices.values()),
                    candidate_visits=sum(len(e["scans"]) for e in self.events.values()),
                    spills=spills, spill_group_count=predicted.spill_group_count)


def overlap_case(allocator, integers, vectors, *, empty_first=False, reverse=False, split_integers=False, second_search=False):
    gprs = tuple(400 + 4 * i for i in range(integers))
    simd = tuple(401 + 4 * i for i in range(vectors))
    live = {v: ((8, 64),) for v in (*gprs, *simd)}
    conflicts = initial_register_constraints(live, frozenset(allocator.classes[0]))
    if second_search:
        for v, c in conflicts.items():
            conflicts[v] = replace(c, first_exclusions=frozenset(allocator.classes[int(bool(v & 3))]))
    groups = small_register_order(live, conflicts)
    if split_integers:
        first, rest = groups
        groups = (first[:16], first[16:17], first[17:], rest)
    if reverse:
        groups = groups[::-1]
    if empty_first:
        groups = ((), *groups)
    return allocator.check(groups, conflicts)


def audit(dll, directory, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor = pefile.PE(data=data, fast_load=True)
    rows, ranges = observe_instruction_ranges(dll, vendor, RANGES)
    for site, operands in ((NEIGHBOR, "qword ptr [rcx + 0x88], r15"),
                           (STORE_GROUP, "qword ptr [rax + 0x88], r12"), (0x8515CB, "qword ptr [r15 + 0x40], rax")):
        assert rows[site].op_str == operands
    _, pe, rvas, sizes = link(directory, source=SOURCE, modes=MODES)
    decoder = NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    c, h = (decode_graph(tool, decoder, cs, pe, rvas[n], sizes[n]) for n in ("count_reads", "twice"))
    p = CompiledSiblings(vendor)
    initialize_terminal_trap(p, vendor)
    p.run_linked(c, h, rvas, "count_reads", until=ALLOCATE)
    allocator = NativeAssignment(p, p.machine.reg_read(reg.UC_X86_REG_RCX))
    cases = {}
    for gpr, simd in ((0, 0), (1, 1), (14, 15), (15, 16), (16, 16), (15, 17), (18, 19), (20, 20)):
        cases[f"gpr_{gpr}_simd_{simd}"] = overlap_case(allocator, gpr, simd)
    for name, options in (("reversed_groups", {"reverse": True}), ("empty_first", {"empty_first": True}),
                          ("second_search", {"second_search": True}), ("three_integer_groups", {"split_integers": True})):
        cases[name] = overlap_case(allocator, 18, 19, **options)
    totals = Counter()
    for case in cases.values():
        spills = case["spills"]
        totals.update(groups=len(case["group_sizes"]), physical_assignments=case["physical_assignments"],
                      first_search=case["first_search"], second_search=case["second_search"],
                      candidate_visits=case["candidate_visits"], spills=len(spills),
                      different_stored_group=sum(v["first_free"] != v["stored_group"] for v in spills),
                      neighbor_comparisons=sum(v["neighbor_comparisons"] for v in spills))
    assert cases["gpr_15_simd_16"]["spills"] == []
    assert [s["first_free"] for s in cases["three_integer_groups"]["spills"][:3]] == [0, 1, 2]
    return dict(sha256=REFERENCE_SHA256, ranges=ranges,
                fixture="Original allocator from a linked numerical caller, supplied overlapping virtual live ranges and ordered groups",
                physical_classes=[[p.names[r] for r in group] for group in allocator.classes], totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
