"""Replay Intel's weighted branch-predictor traversal and final cluster order."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R13, UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RSI

from ibot.reference.block_order import (
    branch_cluster_weights, cluster_densities, normal_block_clusters, precise_tsp_order, predictor_cluster_order,
)
from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_cache_block_order import DENSITY, RANGES as CACHE_RANGES
from .audit_intel_default_block_order import profile_graph
from .audit_intel_inline_late_cfg import emit, encode_inputs
from .audit_intel_inline_pipeline import MOV
from .audit_intel_inline_profile_layout import INSTALL, RELEASE, SOLVE
from .audit_intel_layout_modes import BLOCK_TABLES, DEFAULT_SMALL_THRESHOLD
from .audit_intel_normal_block_order import CLUSTER, NormalBlockOrderProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import map_ranges


MODE = 3
PREDICTOR, DENSITIES_READY, DFS_READY, SORT_INPUT, ORDER_READY = 0x815350, 0x8153DC, 0x815A3E, 0x815B99, 0x815C1F
RANGES = {
    "traverse_and_order_weighted_clusters": (PREDICTOR, 0x815EE3),
    "compare_predictor_ancestors_and_density": (0x8172C0, 0x817353),
    "predictor_insertion_sort": (0x817620, 0x81770B),
    "predictor_buffered_sort": (0x8177C0, 0x8178C6),
    "reverse_postorder": (0x3B73D0, 0x3B74BF),
    "record_cluster_transition_count": (0x818190, 0x818395),
    "compute_execution_density": CACHE_RANGES["compute_execution_density"],
    "read_pseudo_instruction_count": CACHE_RANGES["read_pseudo_instruction_count"],
}
SUPPORT = ((0x282760, 0x2827B5), (0x2905C0, 0x29065A), (0x2A9F90, 0x2AA06D), (0x2AB720, 0x2AB8E4),
           (0x2EF3A0, 0x2EF4F9), (0x2F1070, 0x2F113D), (0x32FAF0, 0x32FBA2), (0x5755B0, 0x57582F),
           (0x5A2F90, 0x5A30AB), (0x813C90, 0x814050), (0x817710, 0x8177C0), (0x817F70, 0x818184),
           (0x8185B0, 0x81899E), (0x818D10, 0x818E0B), (0x8192C0, 0x819710), (0x819E30, 0x81A186))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x815395, "mov", "r8b, 1"), (0x8153C3, "call", "qword ptr [rax]"),
        (0x815620, "cmp", "qword ptr [rbx + 0x18], 0"), (0x81565E, "mov", "dword ptr [rax + r10], r15d"),
        (0x8156AF, "call", "0x818d10"), (0x815A44, "call", "0x3b73d0"),
        (0x8172D5, "cmp", "dword ptr [r9 + rax*4], 0"), (0x817334, "comisd", "xmm0, xmmword ptr [rcx + r10*8]"),
    ):
        instruction = instructions[site]
        assert (instruction.mnemonic, instruction.op_str) == (mnemonic, operands), (hex(site), instruction.op_str)
    entries = struct.unpack("<2Q", read_rva(image, BLOCK_TABLES[MODE], 16))
    assert entries == tuple(image.OPTIONAL_HEADER.ImageBase + entry for entry in (PREDICTOR, RELEASE))
    return dict(ranges=ranges, support_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                              for start, end in SUPPORT},
                components=["normal-block-order.json", "cache-block-order.json"],
                synthetic_inputs=["decoded conditional functions and weighted CFGs", "original cluster-map iteration order",
                                  "scalar CPU feature flags and thread stack limit", "runtime allocation and byte copying"])


class PredictorBlockOrderProbe(NormalBlockOrderProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_stack_checks(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(BLOCK_TABLES[MODE], "2Q", PREDICTOR, RELEASE)
        for site, handler in ((PREDICTOR, self.record_layout_call), (DENSITY, self.record_layout_call),
                              (DENSITIES_READY, self.record_graph), (DFS_READY, self.record_dfs),
                              (SORT_INPUT, self.record_order), (ORDER_READY, self.record_order)):
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)

    def record_graph(self, uc, address, size, data):
        context = uc.reg_read(UC_X86_REG_R13)
        self.active_clusters = self.read_clusters(context)
        start, end = self.get(context + 0x20, "2Q")
        density, = self.get(context + 0x38, "Q")
        self.densities = self.get(density, f"{(end - start) // 64}d")
        maps = []
        for row in range(start, end, 64):
            head, count = self.get(row + 8, "2Q")
            cursor, = self.get(head, "Q")
            weights = {}
            for _ in range(count):
                assert cursor != head
                cursor, key, weight = self.get(cursor, "Q8xI4xQ")
                weights[key] = weight
            assert cursor == head and len(weights) == count
            maps.append(weights)
        self.weights = tuple(maps)

    def record_dfs(self, uc, address, size, data):
        self.postorder = self.read_order(uc)
        start, end = self.get(uc.reg_read(UC_X86_REG_RBP) - 0x20, "2Q")
        self.parents = self.get(start, f"{(end - start) // 4}I")

    def read_order(self, uc):
        start, end = uc.reg_read(UC_X86_REG_RBX), uc.reg_read(UC_X86_REG_RSI)
        return self.get(start, f"{(end - start) // 4}I")

    def record_order(self, uc, address, size, data):
        self.order_stages.append(self.read_order(uc))

    def predict(self, rows, sizes, threshold, samples=100, quality=1.0):
        self.active_clusters, self.order_stages = (), []
        self.put(self.caller + 0x1A8, "Q", samples)
        indices = tuple(range(len(rows)))
        graph = profile_graph(rows)
        chosen, changed = self.order(rows, threshold, mode=MODE)
        if samples == UNKNOWN_COUNT or quality != 1.0:
            assert chosen == indices and not self.layout_calls and not self.order_stages
            return chosen, changed, "profile_declined"
        if len(rows) <= threshold:
            assert chosen == precise_tsp_order(graph) and self.layout_calls == [SOLVE, INSTALL, RELEASE]
            return chosen, changed, "precise_tsp"

        clusters = normal_block_clusters(graph, indices)
        slots, contents = zip(*self.active_clusters, strict=True)
        assert (self.candidates, tuple(self.merges), contents) == clusters
        expected_weights = branch_cluster_weights(clusters, len(rows))
        assert self.weights == expected_weights
        expected_densities = cluster_densities(contents, tuple(row[0] for row in rows), sizes)
        assert tuple(self.densities[i] for i in slots) == expected_densities
        layout = predictor_cluster_order(slots, self.weights, self.densities)
        assert (self.postorder, self.parents, *self.order_stages) == layout
        assert self.layout_calls == [PREDICTOR, CLUSTER, DENSITY, INSTALL, RELEASE]
        blocks = dict(self.active_clusters)
        assert chosen == tuple(node for cluster in layout.cluster_order for node in blocks[cluster])
        return chosen, changed, "predictor"


def compare(image):
    probe, encoder, fixups, padding = PredictorBlockOrderProbe(image), EmissionProbe(image), BranchFixupProbe(image), BlockAlignmentProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, witnesses = Counter(), []
    digest = hashlib.sha256()
    for count, right, empty, threshold in product((4, 10, 11, 17), (False, True), (False, True), (0, DEFAULT_SMALL_THRESHOLD)):
        rows, sizes, _ = probe.prepare(count, right, empty, 1.0)
        order, changed, strategy = probe.predict(rows, sizes, threshold)
        graph, _, _, _ = probe.repair_and_align(rows)
        body, blocks, _ = encode_inputs(graph, encoder, probe.opcodes)
        binary, branches, _ = emit(blocks, body, fixups, padding, decoder)
        totals.update(functions=1, changed=changed, branch_targets=len(branches))
        totals[strategy] += 1
        digest.update(bytes(order) + len(binary).to_bytes(4, "little") + binary)

    pair_edges = tuple((i, i + 1, 1000 + i) for i in range(0, 16, 2))
    transitions = ((0, 2, 97), (1, 5, 22), (0, 4, 91), (0, 6, 0), (2, 6, 16), (2, 8, 20), (4, 8, 30),
                   (4, 12, 53), (6, 10, 22), (8, 10, 53), (12, 2, 13), (14, 12, 220), (8, 2, 23),
                   (10, 10, 500), (10, 0, 499), (2, 10, 0), (2, 4, 12), (0, 14, 31))
    for profile, add_reverse, count_scale in product(("original", "ties", "unknown", "zeros"), (False, True), (0, 1, 43)):
        weights = {"original": lambda count: count, "ties": lambda count: min(count, 10),
                   "unknown": lambda count: UNKNOWN_COUNT if count == 22 else count, "zeros": lambda count: 0}
        edges = pair_edges + tuple((source, target, weights[profile](count)) for source, target, count in transitions)
        blocks, _ = probe.prepare_function(16, 1.0)
        sizes = []
        for i, block in enumerate(blocks):
            count = 1 + i % 3
            sizes.append(3 * count)
            probe.write_block_code(block, (MOV,) * count, 0)
            probe.put(block + 0x98, "Q", 10 + i * count_scale)
        for source, target, count in reversed(edges) if add_reverse else edges:
            probe.add_edge(blocks[source], blocks[target], count, 0)
        rows = probe.describe_graph(blocks, ())
        order, _, strategy = probe.predict(rows, sizes, 0)
        assert strategy == "predictor" and order[0] == 0
        totals.update(weighted_graphs=1, weight_rows=sum(map(len, probe.weights)), visited_clusters=len(probe.postorder),
                      unreached_clusters=len(probe.active_clusters) - len(probe.postorder))
        digest.update(bytes(order) + bytes(probe.parents) + bytes(probe.postorder))
        if not add_reverse and count_scale == 43:
            witnesses.append(dict(profile=profile, clusters=probe.active_clusters, parents=probe.parents,
                                  postorder=probe.postorder, before_sort=probe.order_stages[0], final=probe.order_stages[1]))

    for count in (33, 34, 41):
        blocks, _ = probe.prepare_function(count, 1.0)
        for i, block in enumerate(blocks):
            probe.write_block_code(block, (MOV,), 0)
            probe.put(block + 0x98, "Q", i % 11)
        order, _, strategy = probe.predict(probe.describe_graph(blocks, ()), (3,) * count, 0)
        assert strategy == "predictor" and probe.postorder == (0,)
        totals.update(disconnected_graphs=1, buffered_sorts=count > 33)
        digest.update(bytes(order))

    for samples, quality in ((UNKNOWN_COUNT, 1.0), (100, 0.5)):
        rows, sizes, _ = probe.prepare(11, False, False, quality)
        _, changed, strategy = probe.predict(rows, sizes, 0, samples, quality)
        assert strategy == "profile_declined" and not changed
        totals[strategy] += 1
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
