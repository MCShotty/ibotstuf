"""Replay Intel's normal block ordering and the emitted conditional branches."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_GS_BASE, UC_X86_REG_RBX, UC_X86_REG_RSP

from ibot.reference.block_order import normal_block_clusters, precise_tsp_order
from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_default_block_order import DefaultBlockOrderProbe, profile_graph
from .audit_intel_inline_clone_worker import STACK
from .audit_intel_inline_late_cfg import emit, encode_inputs
from .audit_intel_inline_profile_layout import INSTALL, RELEASE, SOLVE
from .audit_intel_layout_modes import BLOCK_MODE, BLOCK_TABLES, DEFAULT_SMALL_THRESHOLD, SMALL_THRESHOLD
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import map_ranges


NORMAL_MODE = 2
NORMAL, CLUSTER, SORTED, MERGED, FLATTEN = 0x815270, 0x813500, 0x813851, 0x813AAD, 0x8152B2
CLUSTER_TABLE, CLUSTER_OPTION, CPU_DISPATCH = 0x1B6E260, 0x2228F20, 0x215BE80
STACK_PROBE, COOKIE_CHECK, COOKIE = 0x5509F0, 0x3BAB10, 0x215BEC0
TABLES = {
    BLOCK_TABLES[NORMAL_MODE]: (NORMAL, RELEASE),
    CLUSTER_TABLE: (CLUSTER, 0x813BB0, 0x331AA0, 0x813C30, 0x273C10, 0x813C70),
}
RANGES = {
    "build_and_merge_block_clusters": (CLUSTER, 0x813BA8),
    "reset_clustering_context": (0x813BB0, 0x813C2D),
    "sort_cluster_edges": (0x813C30, 0x813C66),
    "require_cluster_tail_and_head": (0x813C70, 0x813C8F),
    "flatten_normal_block_clusters": (NORMAL, 0x815346),
    "compare_edge_weights_and_original_indices": (0x819870, 0x819B4E),
    "partition_edge_sort": (0x81A7E0, 0x81AD2A),
}
SUPPORT = ((0x273C10, 0x273C11), (0x291450, 0x291730), (0x34CC10, 0x34CC6C), (0x55C800, 0x55C8C3),
           (0x55D050, 0x55D1B6), (0x813450, 0x8134F4), (0x817CC0, 0x817F70), (0x8183A0, 0x818582),
           (0x81A5A0, 0x81A7E0), (0x81BD20, 0x81BF00), (0x81C4A0, 0x81C5EE), (0x1706EA0, 0x1706F34))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x8137B3, "mov", "qword ptr [rdx + 0x10], r8"), (0x8138A6, "cmp", "rcx, qword ptr [rax]"),
        (0x81393A, "call", "qword ptr [rax + 0x28]"), (0x813995, "call", "0x2b2d60"),
        (0x813C77, "cmp", "qword ptr [rcx - 8], rax"), (0x813C84, "cmp", "qword ptr [rcx], rax"),
        (0x81999D, "cmp", "r9, qword ptr [rdi + 0x10]"), (0x8199AA, "mov", "ecx, dword ptr [r11 + 0xa0]"),
        (0x819A70, "mov", "ecx, dword ptr [r10 + 0xa0]"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    assert rip_target(instructions[0x8152A0], 0) == CLUSTER_OPTION
    for table, entries in TABLES.items():
        assert struct.unpack(f"<{len(entries)}Q", read_rva(image, table, len(entries) * 8)) == tuple(
            image.OPTIONAL_HEADER.ImageBase + entry for entry in entries
        )
    return dict(ranges=ranges, support_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                              for start, end in SUPPORT},
                components=["layout-modes.json", "default-block-order.json", "block-order-options.json"],
                synthetic_inputs=["decoded two-arm functions, edge counts and original block indices",
                                  "cyclic and disconnected CFGs", "simulated memory allocation and copying"])


class NormalBlockOrderProbe(DefaultBlockOrderProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((0x1753F00, 0x1753F04), (CPU_DISPATCH, CPU_DISPATCH + 4)),
                   UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(CLUSTER_OPTION & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for table, entries in TABLES.items():
            self.put(table, f"{len(entries)}Q", *entries)
        self.put(CPU_DISPATCH, "I", 0)
        self.put(CLUSTER_OPTION, "B", 0)
        for site, handler in ((NORMAL, self.record_layout_call), (CLUSTER, self.record_layout_call),
                              (SORTED, self.record_sort), (MERGED, self.record_merge), (FLATTEN, self.record_clusters)):
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)

    def install_stack_checks(self, image):
        map_ranges(self.machine, image, ((STACK_PROBE, 0x550A3E), (COOKIE_CHECK, 0x3BAB2E)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((COOKIE, COOKIE + 8),), UC_PROT_READ, reuse_pages=True)
        self.put(STACK + 0x10, "Q", STACK + 0x1000)
        self.machine.reg_write(UC_X86_REG_GS_BASE, STACK)

    def order(self, rows, threshold, *, mode=NORMAL_MODE, expected_graph=None):
        owned = self.pointer_vector(self.caller + 0x3E0)
        self.block_ids = {address: i for i, address in enumerate(owned)}
        self.candidates, self.merges, self.clusters = (), [], ()
        self.put(BLOCK_MODE, "B", mode)
        self.put(SMALL_THRESHOLD, "I", threshold)
        return self.run_reorder(rows, instruction_limit=1_000_000, expected_graph=expected_graph)

    def edge(self, address):
        source, target, weight = self.get(address, "3Q")
        return self.block_ids[source], self.block_ids[target], weight

    def record_sort(self, uc, address, size, data):
        start, end = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x30, "2Q")
        self.candidates = tuple(self.edge(site) for site in range(end - 24, start - 1, -24))

    def record_merge(self, uc, address, size, data):
        self.merges.append(self.edge(uc.reg_read(UC_X86_REG_RSP) + 0x58))

    def record_clusters(self, uc, address, size, data):
        context, = self.get(uc.reg_read(UC_X86_REG_RBX) + 8, "Q")
        self.clusters = tuple(nodes for _, nodes in self.read_clusters(context))

    def read_clusters(self, context):
        first, end = self.get(context + 8, "2Q")
        clusters = []
        for index, site in enumerate(range(first, end, 24)):
            start, stop = self.get(site, "2Q")
            if start != stop:
                nodes = tuple(self.block_ids[self.get(row, "Q")[0]] for row in range(start, stop, 8))
                clusters.append((index, nodes))
        return tuple(clusters)


def check_order(probe, rows, threshold, quality, samples):
    graph = profile_graph(rows)
    initial = tuple(range(len(rows)))
    chosen, changed = probe.order(rows, threshold)
    if quality != 1.0 or samples == UNKNOWN_COUNT:
        assert chosen == initial and probe.layout_calls == []
        return changed, "declined", chosen
    if len(rows) <= threshold:
        assert probe.layout_calls == [SOLVE, INSTALL, RELEASE] and chosen == precise_tsp_order(graph)
        return changed, "precise_tsp", chosen
    blocks = probe.pointer_vector(probe.caller + 0x3E0)
    indices = tuple(probe.get(block + 0xA0, "I")[0] for block in blocks)
    expected = normal_block_clusters(graph, indices)
    assert probe.layout_calls == [NORMAL, CLUSTER, INSTALL, RELEASE]
    assert (probe.candidates, tuple(probe.merges), probe.clusters) == expected
    assert chosen == tuple(node for cluster in expected.clusters for node in cluster)
    return changed, "normal", chosen


def compare(image):
    probe, encoder, fixups, padding = NormalBlockOrderProbe(image), EmissionProbe(image), BranchFixupProbe(image), BlockAlignmentProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, witnesses = Counter(), []
    digest = hashlib.sha256()
    for count, right, empty, threshold in product((4, 10, 11, 34), (False, True), (False, True), (0, DEFAULT_SMALL_THRESHOLD)):
        for samples, quality in ((100, 1.0), (100, 0.5), (UNKNOWN_COUNT, 1.0)):
            rows, _, _ = probe.prepare(count, right, empty, quality)
            probe.put(probe.caller + 0x1A8, "Q", samples)
            changed, strategy, order = check_order(probe, rows, threshold, quality, samples)
            fixed, _, _, _ = probe.repair_and_align(rows)
            body, blocks, _ = encode_inputs(fixed, encoder, probe.opcodes)
            binary, branches, _ = emit(blocks, body, fixups, padding, decoder)
            totals.update(functions=1, changed=changed, branch_targets=len(branches))
            totals[strategy] += 1
            digest.update(bytes(order) + len(binary).to_bytes(4, "little") + binary)
            if count in (11, 34) and right and not empty and threshold == DEFAULT_SMALL_THRESHOLD and strategy == "normal":
                witnesses.append(dict(blocks=count, order=order, clusters=probe.clusters, merges=probe.merges, branches=branches))

    topology = ((0, 1), (0, 2), (1, 2), (1, 3), (2, 0), (2, 4), (3, 3),
                (3, 5), (4, 1), (5, 4), (6, 7), (7, 6))
    for weights, reverse_indices, reverse_edges in product(((0,), (UNKNOWN_COUNT,), (3,),
                                                              (0, 1, 30, 9, 220, UNKNOWN_COUNT)),
                                                             (False, True), (False, True)):
        blocks, _ = probe.prepare_function(9, 1.0)
        if reverse_indices:
            for i, block in enumerate(blocks):
                probe.put(block + 0xA0, "I", len(blocks) - i - 1)
        edges = tuple((source, target, weights[i % len(weights)]) for i, (source, target) in enumerate(topology))
        for source, target, weight in reversed(edges) if reverse_edges else edges:
            probe.add_edge(blocks[source], blocks[target], weight, 0)
        rows = probe.describe_graph(blocks, ())
        _, strategy, order = check_order(probe, rows, 0, 1.0, 100)
        assert strategy == "normal" and order[0] == 0 and (8,) in probe.clusters
        assert all(source != target and target != 0 for source, target, _ in probe.merges)
        totals.update(graphs=1, ordered_edges=len(probe.candidates), merges=len(probe.merges))
        for edge in probe.candidates + tuple(probe.merges):
            digest.update(struct.pack("<2BQ", *edge))
        digest.update(bytes(order))
        if reverse_edges and len(weights) == 1:
            witnesses.append(dict(weight=weights[0], reversed_indices=reverse_indices, order=order,
                                  clusters=probe.clusters, merges=probe.merges))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
