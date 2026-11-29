"""Replay Intel's optional minimum-branch cluster score and queue updates."""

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
from unicorn.x86_const import UC_X86_REG_RBP, UC_X86_REG_RCX

from ibot.reference.block_order import min_branch_clusters, normal_block_clusters, precise_tsp_order
from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_default_block_order import profile_graph
from .audit_intel_inline_late_cfg import emit, encode_inputs
from .audit_intel_inline_profile_layout import INSTALL, RELEASE, SOLVE
from .audit_intel_layout_modes import BRANCH_CLUSTERS, DEFAULT_SMALL_THRESHOLD
from .audit_intel_normal_block_order import CLUSTER, NORMAL, NormalBlockOrderProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import map_ranges


BUILD_SCORES, SCORES_READY, UPDATE, QUEUE_READY = 0x814050, 0x8142F6, 0x814340, 0x8146C3
ALT_TABLE = 0x1B6E290
ALT_METHODS = (CLUSTER, 0x814750, 0x331AE0, BUILD_SCORES, UPDATE, 0x813C70)
RANGES = {
    "register_min_branch_clusters": (0x20C6A8, 0x20C724),
    "construct_alternate_clustering_context": (0x33043D, 0x330545),
    "build_signed_edge_scores": (BUILD_SCORES, 0x814336),
    "prune_and_update_competing_edge_scores": (UPDATE, 0x814743),
    "reset_alternate_context": (0x814750, 0x8147D9),
    "sort_edges_by_adjusted_gain": (0x819B50, 0x819D09),
    "compare_scores_and_original_indices": (0x81AD30, 0x81AFE1),
}
SUPPORT = ((0x282760, 0x2827B5), (0x2F1070, 0x2F113D), (0x813C90, 0x814050), (0x8174E0, 0x81761E),
           (0x817AD0, 0x817CB1), (0x818100, 0x818395), (0x81AFF0, 0x81BD1B), (0x81BEE0, 0x81C2B8),
           (0x81C5F0, 0x81C6B6))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x20C6A8], 0) == BRANCH_CLUSTERS
    assert instructions[0x20C6A8].operands[1].imm == 0
    assert image.get_string_at_rva(rip_target(instructions[0x20C718], 1)) == b"min-branch-clusters"
    assert rip_target(instructions[0x33047E], 1) == ALT_TABLE
    for site, mnemonic, operands in (
        (0x8140D9, "sub", "rsi, qword ptr [r8]"), (0x814133, "sub", "rsi, qword ptr [rdx]"),
        (0x814432, "call", "qword ptr [rax + 0x28]"), (0x814534, "add", "qword ptr [rcx + 0x28], rax"),
        (0x8145EC, "add", "qword ptr [rax + 0x28], rcx"), (0x8146BE, "call", "0x819b50"),
        (0x81AE4F, "setl", "al"), (0x81ADF1, "setg", "al"),
    ):
        instruction = instructions[site]
        assert (instruction.mnemonic, instruction.op_str) == (mnemonic, operands), (hex(site), instruction.op_str)
    entries = struct.unpack("<6Q", read_rva(image, ALT_TABLE, 48))
    assert entries == tuple(image.OPTIONAL_HEADER.ImageBase + site for site in ALT_METHODS)
    return dict(ranges=ranges, support_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                              for start, end in SUPPORT},
                components=["normal-block-order.json", "layout-modes.json"],
                synthetic_inputs=["decoded conditional functions and competing edge profiles",
                                  "signed score overflow, cyclic and disconnected graphs", "native allocator state"])


class NativeMinBranchClusters:
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.put(ALT_TABLE, "6Q", *ALT_METHODS)
        self.put(BRANCH_CLUSTERS, "B", 1)
        for site, handler in ((BUILD_SCORES, self.record_context), (SCORES_READY, self.record_scores),
                              (QUEUE_READY, self.record_queue)):
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)

    def order(self, rows, threshold, **kwargs):
        self.initial_scores, self.queues = None, []
        return super().order(rows, threshold, **kwargs)

    def record_context(self, uc, address, size, data):
        self.cluster_context = uc.reg_read(UC_X86_REG_RCX)

    def scores(self):
        head, count = self.get(self.cluster_context + 0x98, "2Q")
        cursor, = self.get(head, "Q")
        rows = {}
        for _ in range(count):
            assert cursor != head
            cursor, source, target, _, gain = self.get(cursor, "Q8x3Qq")
            rows[self.block_ids[source], self.block_ids[target]] = gain
        assert cursor == head and len(rows) == count
        return rows

    def record_scores(self, uc, address, size, data):
        self.initial_scores = self.scores()

    def record_queue(self, uc, address, size, data):
        vector, = self.get(uc.reg_read(UC_X86_REG_RBP) + 0x6F, "Q")
        start, end = self.get(vector, "2Q")
        scores = self.scores()
        self.queues.append(tuple((*edge, scores[edge[:2]])
                                 for edge in (self.edge(site) for site in range(end - 24, start - 1, -24))))

    def check_clustering(self, expected):
        assert (self.initial_scores, tuple(self.queues), tuple(self.merges)) == expected[:3]
        assert self.candidates == tuple(row[:3] for row in expected.queues[0])


class MinBranchClusterProbe(NativeMinBranchClusters, NormalBlockOrderProbe):
    def min_order(self, rows, threshold, samples=100, quality=1.0):
        self.put(self.caller + 0x1A8, "Q", samples)
        graph = profile_graph(rows)
        chosen, changed = self.order(rows, threshold)
        if samples == UNKNOWN_COUNT or quality != 1.0:
            assert chosen == tuple(range(len(rows))) and not self.layout_calls and self.initial_scores is None
            return chosen, changed, "profile_declined"
        if len(rows) <= threshold:
            assert chosen == precise_tsp_order(graph) and self.layout_calls == [SOLVE, INSTALL, RELEASE]
            assert self.initial_scores is None and not self.queues
            return chosen, changed, "precise_tsp"

        owned = self.pointer_vector(self.caller + 0x3E0)
        indices = tuple(self.get(block + 0xA0, "I")[0] for block in owned)
        expected = min_branch_clusters(graph, indices)
        assert self.layout_calls == [NORMAL, CLUSTER, INSTALL, RELEASE]
        self.check_clustering(expected)
        assert self.clusters == expected.clusters
        assert chosen == tuple(block for cluster in expected.clusters for block in cluster)
        return chosen, changed, "min_branch"


def compare(image):
    probe, encoder, fixups, padding = MinBranchClusterProbe(image), EmissionProbe(image), BranchFixupProbe(image), BlockAlignmentProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, witnesses = Counter(), []
    digest = hashlib.sha256()
    for count, right, empty, threshold in product((4, 10, 11, 14), (False, True), (False, True), (0, DEFAULT_SMALL_THRESHOLD)):
        rows, _, _ = probe.prepare(count, right, empty, 1.0)
        order, changed, strategy = probe.min_order(rows, threshold)
        graph, _, _, _ = probe.repair_and_align(rows)
        body, blocks, _ = encode_inputs(graph, encoder, probe.opcodes)
        binary, branches, _ = emit(blocks, body, fixups, padding, decoder)
        totals.update(functions=1, changed=changed, branch_targets=len(branches))
        totals[strategy] += 1
        digest.update(bytes(order) + len(binary).to_bytes(4, "little") + binary)

    profiles = ((10,), (50, 2, 40, 700, 11, 123), (0, UNKNOWN_COUNT, 30, 10, 5, (1 << 63)))
    for count, profile, reversed_edges, reversed_indices in product((4, 5, 8), profiles, (False, True), (False, True)):
        blocks, _ = probe.prepare_function(count, 1.0)
        if reversed_indices:
            for i, block in enumerate(blocks):
                probe.put(block + 0xA0, "I", count - i - 1)
        pairs = tuple((a, b) for a, b in product(range(count), repeat=2) if b != a or a % 2 == 1)
        edges = tuple((a, b, profile[i % len(profile)]) for i, (a, b) in enumerate(pairs))
        for a, b, count_word in reversed(edges) if reversed_edges else edges:
            probe.add_edge(blocks[a], blocks[b], count_word, 0)
        rows = probe.describe_graph(blocks, ())
        order, _, strategy = probe.min_order(rows, 0)
        assert strategy == "min_branch" and order[0] == 0
        layout = normal_block_clusters(profile_graph(rows), tuple(range(count - 1, -1, -1) if reversed_indices else range(count)))
        normal_order = tuple(block for cluster in layout.clusters for block in cluster)
        rescored = sum(gain != probe.initial_scores[a, b] for queue in probe.queues for a, b, _, gain in queue)
        negative = sum(queue[0][3] < 0 for queue in probe.queues if queue)
        totals.update(cyclic_graphs=1, scores=len(probe.initial_scores), queue_rows=sum(map(len, probe.queues)),
                      rescored_candidates=rescored, negative_gain_merges=negative, changes_from_normal=order != normal_order)
        digest.update(bytes(order))
        for queue in probe.queues:
            digest.update(struct.pack("<I", len(queue)))
            for candidate in queue:
                digest.update(struct.pack("<2BQq", *candidate))
        if count == 5 and not reversed_edges and not reversed_indices:
            witnesses.append(dict(profile=profile, order=order, normal_order=normal_order,
                                  selected=[queue[0] for queue in probe.queues if queue]))

    for samples, quality in ((UNKNOWN_COUNT, 1.0), (100, 0.5)):
        rows, _, _ = probe.prepare(11, True, False, quality)
        _, changed, strategy = probe.min_order(rows, 0, samples, quality)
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
