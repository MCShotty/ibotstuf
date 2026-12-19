"""Compare interval interference and virtual ordering before physical register allocation in the original DLL."""

import argparse
from collections import Counter
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_register_coloring import RegisterConstraints, choose_vector_register
from ibot.reference.vector_register_interference import VIRTUAL_BASE, initial_register_constraints, small_register_order
from .audit_intel_mispredict_spill_exclusions import register_classes
from .audit_intel_pass_dispatch import read_rva
from .audit_intel_vector_register_coloring import RegisterColoringProbe, audit as replay_linked_cases, tree_nodes
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import VTABLE
from .llvm19_mc import build_encoder


INTERFERE, CLASS_MASK_READY, AFTER_INTERFERE, ORDER = 0x84EFA0, 0x84F038, 0x34524E, 0x8509F0


def native_intervals(probe, node):
    # This is a multimap. Two disjoint uses of a definition can share a start.
    head, count = probe.get(node + 0x30, "2Q")
    pending = [probe.get(head + 8, "Q")[0]]
    result = []
    while pending:
        entry = pending.pop()
        if entry == head:
            continue
        left, _, right = probe.get(entry, "3Q")
        bounds = probe.get(entry + 0x20, "2Q")
        assert bounds[0] <= bounds[1] and len(result) < count
        result.append(bounds)
        pending.extend((left, right))
    assert len(result) == count
    return tuple(sorted(result))


def native_constraints(probe, nodes):
    return {v: RegisterConstraints(*(frozenset(tree_nodes(probe, node + offset)) for offset in (0x70, 0x50, 0x60)))
            for v, node in nodes.items() if v >= VIRTUAL_BASE}


def class_tables(image):
    base = image.OPTIONAL_HEADER.ImageBase
    # Both ordering capacities return 16. Selection reads two separate MC class descriptors.
    def target(slot):
        return struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] - base

    assert target(0x2D8) == target(0x2E0) and read_rva(image, target(0x2D8), 6) == bytes.fromhex("b810000000c3")
    classes = tuple(register_classes(image))
    result = []
    for slot in (0x560, 0x558):
        body = read_rva(image, target(slot), 11)
        assert body[:6] == bytes.fromhex("488b42184805") and body[10] == 0xC3
        offset, = struct.unpack_from("<I", body, 6)
        assert offset % 32 == 0
        result.append(classes[offset // 32][-1])
    return tuple(result)


class InterferenceProbe(RegisterColoringProbe):
    def __init__(self, image):
        super().__init__(image)
        self.static_classes = class_tables(image)
        _, aliases, _ = decode_aliases(image)
        self.integer_aliases = frozenset().union(*(aliases[r] for r in self.static_classes[0]))
        self.events = []
        for pc in (INTERFERE, CLASS_MASK_READY, AFTER_INTERFERE, ORDER):
            self.machine.hook_add(UC_HOOK_CODE, self.inspect_ranges, begin=pc, end=pc)

    def inspect_ranges(self, machine, pc, size, data):
        self.events.append(pc)
        if pc == INTERFERE:
            self.range_state = machine.reg_read(reg.UC_X86_REG_RCX)
            self.live_nodes = tree_nodes(self, self.range_state + 0x10)
            self.live = self.register_intervals(self.live_nodes)
        elif pc == CLASS_MASK_READY:
            pointer, = self.get(machine.reg_read(reg.UC_X86_REG_RSP) + 0x40, "Q")
            words = self.get(pointer, f"{(len(self.names) + 63) // 64}Q")
            assert {i for i in range(len(self.names)) if words[i // 64] >> (i % 64) & 1} == self.integer_aliases
        elif pc == AFTER_INTERFERE:
            self.initial_graph = initial_register_constraints(self.live, self.integer_aliases)
            assert self.initial_graph == native_constraints(self, self.live_nodes)
        else:
            assert machine.reg_read(reg.UC_X86_REG_RCX) == self.range_state
            assert self.live == {r: native_intervals(self, n) for r, n in self.live_nodes.items()}
            refined = native_constraints(self, self.live_nodes)
            self.graph = {}
            for v, source in self.initial_graph.items():
                assert source.first_exclusions == refined[v].first_exclusions and source.neighbors == refined[v].neighbors
                self.graph[v] = RegisterConstraints(source.first_exclusions, refined[v].second_exclusions, source.neighbors)
            self.modeled_groups = small_register_order(self.live, self.graph)

    def register_intervals(self, nodes):
        return {r: native_intervals(self, n) for r, n in nodes.items()}

    def verify(self):
        report = super().verify()
        assert self.events == [INTERFERE, CLASS_MASK_READY, AFTER_INTERFERE, ORDER]
        assert list(self.modeled_groups) == self.groups
        assigned = {}
        for raw, group in zip(self.static_classes, self.modeled_groups, strict=True):
            candidates = tuple(self.roots[r] for r in raw)
            for v in group:
                assert candidates == self.class_roots[v]
                choice = choose_vector_register(candidates, self.graph[v], assigned)
                assert choice == self.choices[v]
                assigned[v] = choice.physical
        report["intervals"] = {str(r): self.live[r] for r in sorted(self.live)}
        report["virtual_order"] = self.modeled_groups
        report["initial_physical_exclusions"] = {str(v): sorted(self.initial_graph[v].first_exclusions)
                                                 for v in sorted(self.graph)}
        report["removed_for_second_pass"] = {str(v): sorted(c.first_exclusions - c.second_exclusions)
                                             for v, c in sorted(self.graph.items())}
        return report


def audit(dll, work, tool):
    report = replay_linked_cases(dll, work, tool, probe_class=InterferenceProbe)
    totals = Counter()
    for case in report["cases"]:
        records = case["choices"]
        totals.update(live_intervals=sum(map(len, case["intervals"].values())), initial_graphs=1,
                      virtuals_ordered=len(records), directed_virtual_edges=sum(len(c["neighbors"]) for c in records),
                      initial_physical_exclusions=sum(map(len, case["initial_physical_exclusions"].values())),
                      removed_for_second_pass=sum(map(len, case["removed_for_second_pass"].values())))
    report["totals"].update(totals)
    return report


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        result = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(result, indent=2) + "\n")
