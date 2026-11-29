"""Replay Intel's seed, cluster shuffle, layout installation and branch fixups."""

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
from unicorn.x86_const import UC_X86_REG_GS_BASE, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_RCX, UC_X86_REG_RDI

from ibot.reference.block_order import cluster_shuffle_order, normal_block_clusters, seeded_mt19937
from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_default_block_order import profile_graph
from .audit_intel_inline_clone_worker import STACK
from .audit_intel_inline_late_cfg import emit, encode_inputs
from .audit_intel_inline_profile_layout import INSTALL, RELEASE
from .audit_intel_layout_modes import BLOCK_TABLES, DEFAULT_SMALL_THRESHOLD
from .audit_intel_normal_block_order import CLUSTER, NormalBlockOrderProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_random_strategies import SEED
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import map_ranges


MODE, DEFAULT_SEED = 7, 42
SHUFFLE, ACTIVE_CLUSTERS, ORDER_READY, GENERATE = 0x816D50, 0x816DCC, 0x81718A, 0x817360
STACK_PROBE, COOKIE_CHECK, COOKIE = 0x5509F0, 0x3BAB10, 0x215BEC0
RANGES = {
    "default_seed": (0x231CEB, 0x231CF5),
    "choose_clustering_and_shuffle": (SHUFFLE, 0x8172B2),
    "mt19937_draw": (GENERATE, 0x8174DE),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x231CEB], 0) == rip_target(instructions[0x816F40], 1) == SEED
    assert instructions[0x231CEB].operands[1].imm == DEFAULT_SEED
    for site, mnemonic, operands in (
        (0x816D8A, "xor", "r8d, r8d"), (0x816F68, "imul", "edx, eax, 0x6c078965"),
        (0x816F80, "lea", "r9, [r13 + 4]"), (0x81706C, "mov", "dword ptr [r9 + rdx*4], ecx"),
        (0x8171F0, "call", "0x172c760"), (0x81739D, "and", "ecx, 0x9908b0df"),
    ):
        instruction = instructions[site]
        assert (instruction.mnemonic, instruction.op_str) == (mnemonic, operands), (hex(site), instruction.op_str)
    entries = struct.unpack("<2Q", read_rva(image, BLOCK_TABLES[MODE], 16))
    assert entries == tuple(image.OPTIONAL_HEADER.ImageBase + entry for entry in (SHUFFLE, RELEASE))
    return dict(ranges=ranges, seed_default=DEFAULT_SEED, components=["normal-block-order.json", "split-random-strategies.json"],
                synthetic_inputs=["decoded conditional functions and disconnected clusters", "controlled random seeds",
                                  "native MT19937 state continued across twist boundaries", "thread stack limit"])


class ClusterShuffleProbe(NormalBlockOrderProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (STACK_PROBE, 0x550A3E), (COOKIE_CHECK, 0x3BAB2E)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((COOKIE, COOKIE + 8),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(SEED & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(STACK + 0x10, "Q", STACK + 0x1000)
        self.machine.reg_write(UC_X86_REG_GS_BASE, STACK)
        self.put(BLOCK_TABLES[MODE], "2Q", SHUFFLE, RELEASE)
        for site, handler in ((SHUFFLE, self.record_layout_call), (ACTIVE_CLUSTERS, self.record_incoming),
                              (ORDER_READY, self.record_order)):
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)

    def record_incoming(self, uc, address, size, data):
        self.incoming_clusters = self.read_clusters(uc.reg_read(UC_X86_REG_RDI))

    def record_order(self, uc, address, size, data):
        first, end = uc.reg_read(UC_X86_REG_R13), uc.reg_read(UC_X86_REG_R12)
        self.cluster_order = tuple(self.get(row, "I")[0] for row in range(first, end, 4))

    def shuffle(self, rows, seed, samples, quality):
        self.incoming_clusters, self.cluster_order = (), ()
        self.put(SEED, "I", seed)
        self.put(self.caller + 0x1A8, "Q", samples)
        chosen, changed = self.order(rows, DEFAULT_SMALL_THRESHOLD, mode=MODE)
        assert self.get(SEED, "I") == (seed,)
        if samples == UNKNOWN_COUNT or quality != 1.0:
            assert not self.layout_calls and not self.incoming_clusters and not self.cluster_order
            assert chosen == tuple(range(len(rows)))
            return chosen, changed

        clusters = normal_block_clusters(profile_graph(rows), tuple(range(len(rows))))
        assert self.layout_calls == [SHUFFLE, CLUSTER, INSTALL, RELEASE]
        assert (self.candidates, tuple(self.merges)) == (clusters.candidates, clusters.merges)
        assert tuple(nodes for _, nodes in self.incoming_clusters) == clusters.clusters
        contents = dict(self.incoming_clusters)
        assert self.cluster_order[0] == self.incoming_clusters[0][0]
        assert sorted(self.cluster_order) == sorted(contents)
        assert chosen == tuple(node for index in self.cluster_order for node in contents[index])
        assert chosen == cluster_shuffle_order(clusters.clusters, seed)
        return chosen, changed

    def random_values(self, seed, count):
        self.heap_cursor, self.allocations = self.heap_base, {}
        state = self.reserve(0x1388)
        words = seeded_mt19937(seed).getstate()[1][:-1]
        self.put(state, "625I", 624, *words)
        self.put(state + 0x1384, "I", 0xFFFFFFFF)
        return tuple(self.call(GENERATE, ((UC_X86_REG_RCX, state),), count=16_000) for _ in range(count))


def compare(image):
    probe, encoder, fixups, padding = ClusterShuffleProbe(image), EmissionProbe(image), BranchFixupProbe(image), BlockAlignmentProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    seeds = (0, 1, DEFAULT_SEED, 0xDEADBEEF, 0xFFFFFFFF)
    totals, examples = Counter(), []
    digest = hashlib.sha256()
    for count, right, empty, seed in product((4, 10, 11), (False, True), (False, True), seeds):
        rows, _, _ = probe.prepare(count, right, empty, 1.0)
        chosen, changed = probe.shuffle(rows, seed, 100, 1.0)
        fixed, _, _, _ = probe.repair_and_align(rows)
        body, blocks, _ = encode_inputs(fixed, encoder, probe.opcodes)
        binary, branches, _ = emit(blocks, body, fixups, padding, decoder)
        totals.update(functions=1, changed=changed, emitted_targets=len(branches))
        digest.update(bytes(chosen) + len(binary).to_bytes(4, "little") + binary)

    for count, seed in product((1, 2, 3, 4, 9, 19, 41), seeds):
        blocks, _ = probe.prepare_function(count, 1.0)
        rows = probe.describe_graph(blocks, ())
        order, changed = probe.shuffle(rows, seed, 100, 1.0)
        totals.update(disconnected_graphs=1, shuffled=changed)
        digest.update(bytes(order))
        if count == 9:
            examples.append(dict(seed=seed, order=order))

    for count, (samples, quality) in product((4, 11), ((UNKNOWN_COUNT, 1.0), (100, 0.5))):
        rows, _, _ = probe.prepare(count, True, False, quality)
        _, changed = probe.shuffle(rows, DEFAULT_SEED, samples, quality)
        assert not changed
        totals["profile_declines"] += 1

    for seed in seeds:
        rng = seeded_mt19937(seed)
        samples = probe.random_values(seed, 1_501)
        assert samples == tuple(rng.getrandbits(32) for _ in samples)
        digest.update(struct.pack(f"<{len(samples)}I", *samples))
        totals["random_draws"] += len(samples)
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), examples=examples)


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
