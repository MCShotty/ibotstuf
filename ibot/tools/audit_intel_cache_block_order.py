"""Replay Intel's cache ordering, cluster density and cold-count clearing."""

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
from unicorn.x86_const import UC_X86_REG_RBP, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RSP

from ibot.reference.block_order import cache_block_layout, normal_block_clusters, precise_tsp_order
from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_default_block_order import profile_graph
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_late_cfg import emit, encode_inputs
from .audit_intel_inline_pipeline import MOV
from .audit_intel_inline_profile_layout import INSTALL, RELEASE, SOLVE
from .audit_intel_layout_modes import BLOCK_TABLES, DEFAULT_SMALL_THRESHOLD
from .audit_intel_normal_block_order import CLUSTER, CLUSTER_OPTION, NormalBlockOrderProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import map_ranges


MODE, COLD_THRESHOLD = 4, 0x2229000
CACHE, DENSITY, DENSITIES_READY, ORDER_READY = 0x815EF0, 0x812DA0, 0x815FA8, 0x81629A
RANGES = {
    "default_cold_threshold": (0x231A8B, 0x231AE0),
    "default_print_clusters": (0x231B38, 0x231BB9),
    "build_sort_and_flag_cache_clusters": (CACHE, 0x816458),
    "compute_execution_density": (DENSITY, 0x81309F),
    "read_pseudo_instruction_count": (0x2C44B0, 0x2C44B7),
    "stable_insertion_sort_by_density": (0x8178D0, 0x8179B6),
    "stable_buffered_sort_by_density": (0x8179C0, 0x817AC6),
}
SUPPORT = ((0x817710, 0x8177C0), (0x817F70, 0x818100), (0x8189A0, 0x818D06),
           (0x8192C0, 0x819363), (0x81A190, 0x81A27C), (0x81A280, 0x81A591))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x815F34], 1) == rip_target(instructions[0x231ACB], 0) == COLD_THRESHOLD
    assert rip_target(instructions[0x231B38], 0) == CLUSTER_OPTION
    assert instructions[0x231ACB].operands[1].imm == instructions[0x231B38].operands[1].imm == 0
    assert image.get_string_at_rva(rip_target(instructions[0x231A8B], 1)) == b"cold-threshold"
    assert image.get_string_at_rva(rip_target(instructions[0x231BA8], 1)) == b"print-clusters"
    for site, mnemonic, operands in (
        (0x815F67, "imul", "rcx, qword ptr [rdx + 0x98]"), (0x815F7E, "shr", "rcx, 9"),
        (0x812F41, "call", "0x2c44b0"), (0x812F7F, "call", "0x2c5c20"),
        (0x812FA7, "divsd", "xmm6, xmm0"), (0x816128, "lea", "rbp, [rdi + 4]"),
        (0x81636B, "jbe", "0x816393"), (0x816387, "mov", "qword ptr [rax + 0x98], r8"),
    ):
        instruction = instructions[site]
        assert (instruction.mnemonic, instruction.op_str) == (mnemonic, operands), (hex(site), instruction.op_str)
    entries = struct.unpack("<2Q", read_rva(image, BLOCK_TABLES[MODE], 16))
    assert entries == tuple(image.OPTIONAL_HEADER.ImageBase + entry for entry in (CACHE, RELEASE))
    return dict(ranges=ranges, support_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                              for start, end in SUPPORT},
                cold_threshold_default=0, components=["normal-block-order.json", "ext-tsp-inputs.json"],
                synthetic_inputs=["decoded instructions and supplied block and edge counts",
                                  "encoded-size and pseudo-only controls", "thread stack limit and allocation"])


class CacheBlockOrderProbe(NormalBlockOrderProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_stack_checks(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(COLD_THRESHOLD & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(BLOCK_TABLES[MODE], "2Q", CACHE, RELEASE)
        for site, handler in ((CACHE, self.record_layout_call), (DENSITY, self.record_layout_call),
                              (DENSITIES_READY, self.record_densities), (ORDER_READY, self.record_order)):
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)

    def record_densities(self, uc, address, size, data):
        context = uc.reg_read(UC_X86_REG_RBP)
        self.active_clusters = self.read_clusters(context)
        density, = self.get(context + 0x38, "Q")
        self.densities = tuple(self.get(density + 8 * index, "d")[0] for index, _ in self.active_clusters)
        self.cutoff, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x30, "Q")

    def record_order(self, uc, address, size, data):
        first, end = uc.reg_read(UC_X86_REG_RDI), uc.reg_read(UC_X86_REG_RSI)
        self.sorted_clusters = tuple(self.get(row, "I")[0] for row in range(first, end, 4))

    def cache_order(self, rows, sizes, threshold, cutoff_option, samples=100, quality=1.0):
        self.active_clusters, self.densities, self.sorted_clusters, self.cutoff = (), (), (), None
        self.put(COLD_THRESHOLD, "I", cutoff_option)
        self.put(self.caller + 0x1A8, "Q", samples)
        indices = tuple(range(len(rows)))
        graph = profile_graph(rows)
        eligible = samples != UNKNOWN_COUNT and quality == 1.0
        if eligible and len(rows) > threshold:
            clusters = normal_block_clusters(graph, indices)
            layout = cache_block_layout(clusters.clusters, tuple(row[0] for row in rows), sizes, cutoff_option)
            clear = set(layout.cleared_blocks)
            expected = tuple((0, *row[1:]) if i in clear else row for i, row in enumerate(rows))
            chosen, changed = self.order(rows, threshold, mode=MODE, expected_graph=expected)
            assert self.layout_calls == [CACHE, CLUSTER, DENSITY, INSTALL, RELEASE]
            slots, contents = zip(*self.active_clusters, strict=True)
            assert (self.candidates, tuple(self.merges), contents) == clusters
            assert self.cutoff == layout.cold_cutoff and self.densities == layout.densities
            assert self.sorted_clusters == tuple(slots[i] for i in layout.cluster_order)
            assert chosen == tuple(node for i in layout.cluster_order for node in contents[i])
            return chosen, changed, expected, "cache", layout.cleared_blocks

        chosen, changed = self.order(rows, threshold, mode=MODE)
        assert self.cutoff is None and not self.densities
        if eligible:
            assert self.layout_calls == [SOLVE, INSTALL, RELEASE] and chosen == precise_tsp_order(graph)
        else:
            assert not self.layout_calls and chosen == indices
        return chosen, changed, rows, "precise_tsp" if eligible else "profile_declined", ()


def compare(image):
    probe, encoder, fixups, padding = CacheBlockOrderProbe(image), EmissionProbe(image), BranchFixupProbe(image), BlockAlignmentProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, witnesses = Counter(), []
    digest = hashlib.sha256()
    for count, right, empty, option in product((4, 10, 11), (False, True), (False, True), (0, 70, 1000)):
        rows, sizes, _ = probe.prepare(count, right, empty, 1.0)
        order, changed, expected, strategy, cleared = probe.cache_order(rows, sizes, DEFAULT_SMALL_THRESHOLD, option)
        graph, _, _, _ = probe.repair_and_align(expected)
        body, blocks, _ = encode_inputs(graph, encoder, probe.opcodes)
        binary, branches, _ = emit(blocks, body, fixups, padding, decoder)
        totals.update(functions=1, branch_targets=len(branches), changed=changed, cleared_counts=len(cleared))
        totals[strategy] += 1
        digest.update(bytes(order) + bytes(cleared) + len(binary).to_bytes(4, "little") + binary)
        if count == 11 and right and not empty:
            witnesses.append(dict(option=option, cutoff=probe.cutoff, densities=probe.densities, order=order, cleared=cleared))

    pseudo = Row("PHI", 0, ())
    for count, entry_count, option in product((3, 33, 34, 41), (100, UNKNOWN_COUNT), (0, 69, 70, 80, 0xFFFFFFFF)):
        blocks, _ = probe.prepare_function(count, 1.0)
        sizes = []
        for i, block in enumerate(blocks):
            real = 0 if i % 7 == 3 else 1 + (i + 2) % 3
            execution_count = entry_count if i == 0 else 7 * (i % 5) * real if real else 0x30000
            probe.write_block_code(block, (pseudo, *(MOV,) * real), 0)
            probe.put(block + 0x98, "Q", execution_count)
            probe.put(block + 0xA8, "I", 1)
            sizes.append(3 * real)
        rows = probe.describe_graph(blocks, ())
        order, _, _, strategy, cleared = probe.cache_order(rows, sizes, 0, option)
        assert strategy == "cache" and sorted(order) == list(range(count)) and order[0] == 0
        totals.update(disconnected_graphs=1, stable_sorts=count > 33, pseudo_only=sizes.count(0),
                      cleared_counts=len(cleared), threshold_ties=probe.densities.count(probe.cutoff))
        digest.update(bytes(order) + bytes(cleared))

    for samples, quality in ((UNKNOWN_COUNT, 1.0), (100, 0.5)):
        rows, sizes, _ = probe.prepare(11, False, False, quality)
        _, changed, _, strategy, cleared = probe.cache_order(rows, sizes, 0, 1000, samples, quality)
        assert strategy == "profile_declined" and not changed and not cleared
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
