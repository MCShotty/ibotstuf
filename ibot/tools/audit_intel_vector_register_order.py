"""Replay the original register-ordering comparator on interval graphs across its partition thresholds."""

import argparse
from collections import Counter
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.msvc_sort import _heap_sort
from ibot.reference.vector_register_interference import initial_register_constraints, register_allocation_order
from .audit_intel_compiled_sibling_loads import CompiledSiblings, MODES, SOURCE
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vector_register_interference import class_tables
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_x86_native_decode import NativeX86Decoder
from .llvm19_mc import build_encoder


SORT, INSERT, HEAP, PARTITION, NINTHER = 0x8536C0, 0x853830, 0x853AD0, 0x853D00, 0x853D4D
RANGES = {"sort_two_classes": (0x850D29, 0x850D74), "insertion_cutoff": (0x8536D8, 0x8536FA),
          "partition_and_budget": (0x853700, 0x853750), "insertion_or_heap": (0x853786, 0x8537BB),
          "pivot_sampling": (0x853D22, 0x853DB8)}


class SortTrace:
    def __init__(self, probe):
        for site in (INSERT, HEAP, PARTITION, NINTHER):
            probe.machine.hook_add(UC_HOOK_CODE, self.observe, begin=site, end=site)
        self.reset()

    def reset(self):
        self.insertions, self.partitions, self.heaps, self.ninthers = [], [], [], 0

    def observe(self, machine, pc, size, data):
        read = machine.reg_read
        if pc in (INSERT, HEAP):
            length = (read(reg.UC_X86_REG_RDX) - read(reg.UC_X86_REG_RCX)) // 8
            (self.insertions if pc == INSERT else self.heaps).append(length)
        elif pc == PARTITION:
            self.partitions.append((read(reg.UC_X86_REG_R8) - read(reg.UC_X86_REG_RDX)) // 8)
        else:
            self.ninthers += 1

    def report(self):
        assert all(n <= 32 for n in self.insertions) and all(n > 32 for n in self.partitions + self.heaps)
        assert self.ninthers == sum(n >= 42 for n in self.partitions)
        return dict(insertion_sizes=self.insertions, partition_sizes=self.partitions, heap_sizes=self.heaps,
                    nine_element_pivots=self.ninthers)


def intervals(sizes, classes, pattern):
    rng = Random(73)
    live = {}
    for group, (length, physical) in enumerate(zip(sizes, classes, strict=True)):
        for i, root in enumerate(physical):
            start = i * 3
            live[root] = [(start, start + 24)]
        for i in range(length):
            v = 400 + 4 * i + (1 + i % 3 if group else 0)
            if pattern == "unique_spans":
                count = 1 + 17 * i % length
            else:
                count = rng.randrange(1, 4)
            bounds = []
            for span in range(count):
                start = rng.randrange(64) + 128 * span
                width = rng.randrange(12, 33) if pattern == "crowded" else rng.randrange(1, 6)
                bounds.append((start, start + width))
            live[v] = bounds
    return live


def compare(probe, target, trace, sizes, classes, pattern):
    live = intervals(sizes, classes, pattern)
    graph = initial_register_constraints(live, classes[0])
    predicted = register_allocation_order(live, graph)
    state, binding = probe.reserve(0x40), probe.reserve(16)
    header = probe.reserve((len(graph) + 1) * 0x90)
    records = put_address_tree(probe, header, [(v, 0) for v in graph], stride=0x90)
    probe.put(state + 0x10, "2Q", header, len(graph))
    probe.put(binding, "2Q", state, target)
    # The comparator looks up a record and reads only its three container sizes.
    for v, record in records.items():
        probe.put(record + 0x10, "Q", len(live[v]))
        probe.put(record + 0x40, "Q", len(graph[v].neighbors))
        probe.put(record + 0x50, "Q", len(graph[v].first_exclusions))
    groups = []
    for ordered in predicted:
        original = sorted(ordered)
        length = len(original)
        data = probe.reserve(8 * max(length, 1))
        if length:
            probe.put(data, f"{length}Q", *original)
        trace.reset()
        budget = 0 if pattern == "unique_spans" else length
        probe.call(SORT, ((reg.UC_X86_REG_RCX, data), (reg.UC_X86_REG_RDX, data + 8 * length),
                          (reg.UC_X86_REG_R8, budget), (reg.UC_X86_REG_R9, binding)), count=7_000_000)
        actual = probe.get(data, f"{length}Q") if length else ()
        assert ordered == actual, (sizes, pattern, ordered, actual)
        route = trace.report()
        if pattern == "unique_spans":
            assert trace.heaps == [length] and len({len(live[v]) for v in original}) == length
            heap = list(original)
            _heap_sort(heap, 0, length, lambda a, b: len(live[a]) > len(live[b]))
            assert tuple(heap) == actual
        facts = [(len(live[v]), len(graph[v].neighbors), len(graph[v].first_exclusions)) for v in original]
        tight = [(spans, degree, excluded) for spans, degree, excluded in facts if 16 - excluded <= degree]
        incomparable = sum(sa == sb and (da - db) * (ea - eb) < 0 for i, (sa, da, ea) in enumerate(tight)
                           for sb, db, eb in tight[i + 1:])
        groups.append(dict(size=length, distinct_priority_inputs=len(set(facts)), tight_virtuals=len(tight),
                           incomparable_pairs=incomparable, changed_positions=sum(a != b for a, b in zip(original, actual)),
                           ordered_virtuals=list(actual), **route))
    return groups


def audit(dll, directory, tool):
    raw = dll.read_bytes()
    if digest(raw) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor = pefile.PE(data=raw, fast_load=True)
    _, ranges = observe_instruction_ranges(dll, vendor, RANGES)
    _, pe, rvas, sizes = link(directory, source=SOURCE, modes=MODES)
    decoder = NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    c, h = (decode_graph(tool, decoder, cs, pe, rvas[n], sizes[n]) for n in ("count_reads", "twice"))
    p = CompiledSiblings(vendor)
    initialize_terminal_trap(p, vendor)
    p.run_linked(c, h, rvas, "count_reads", until=SORT)
    # The fixture stores up to 257 map nodes in one contiguous allocation.
    p.max_allocation_size = 0x10000
    _, target = p.get(p.machine.reg_read(reg.UC_X86_REG_R9), "2Q")
    classes = tuple(tuple(p.roots[r] for r in group) for group in class_tables(vendor))
    trace = SortTrace(p)
    totals, cases = Counter(), {}
    for pattern in ("short", "crowded", "unique_spans"):
        counts = ((65, 65),) if pattern == "unique_spans" else ((0, 1), (31, 32), (32, 33), (33, 32), (41, 42), (42, 41), (65, 97), (129, 128))
        for a, b in counts:
            groups = compare(p, target, trace, (a, b), classes, pattern)
            cases[f"{pattern}_{a}_{b}"] = groups
            for group in groups:
                totals.update(groups=1, virtuals=group["size"], changed_positions=group["changed_positions"],
                              incomparable_pairs=group["incomparable_pairs"], partitions=len(group["partition_sizes"]),
                              nine_element_pivots=group["nine_element_pivots"], heap_controls=len(group["heap_sizes"]))
    assert totals["incomparable_pairs"] and totals["heap_controls"] == 2
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
