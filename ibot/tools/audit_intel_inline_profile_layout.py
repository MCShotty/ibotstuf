"""Replay the default small-function layout worker on the native inlined caller."""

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
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.alignment import select_block_alignments
from ibot.reference.block_order import precise_tsp_order
from ibot.reference.control_flow import UNKNOWN_COUNT, Block, Edge, EdgeKind, Graph
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_inline_late_cfg import InlineLateCFGProbe, emit, encode_inputs
from .audit_intel_layout_modes import (
    BLOCK_MODE, BRANCH_CLUSTERS, CHOOSE_BLOCK_LAYOUT, DEFAULT_BLOCK_MODE, DEFAULT_SMALL_THRESHOLD,
    SMALL_THRESHOLD, SMALL_TSP_TABLE,
)
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_precise_tsp import RANGES as TSP_RANGES
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import map_ranges


REORDER, SOLVE, RELEASE, INSTALL = 0x331DB0, 0x8147E0, 0x331B80, 0x2C3420
REORDER_DIAGNOSTICS = 0x2204A90
RANGES = {
    "reorder_block_callback": (REORDER, 0x33211F),
    "select_ordering_strategy_and_apply_order": (CHOOSE_BLOCK_LAYOUT, 0x330746),
    "solve_precise_tsp_and_release_work_vectors": (SOLVE, 0x81526E),
    "install_fragment_layout": (INSTALL, 0x2C36AF),
    **{name: TSP_RANGES[name] for name in ("reverse_selected_route", "compare_bytes")},
    "default_block_ordering": (0x20E052, 0x20E071),
    "default_precise_tsp_threshold": (0x20E8EB, 0x20E8F5),
}
SUPPORT = (
    (RELEASE, 0x331BD3), (0x2C33A0, INSTALL), (0x2C2DE0, 0x2C2E81),
    (0x818E10, 0x8192BD), (0x819710, 0x819869), (0x0342C0, 0x03432A), (0x292330, 0x2923CA),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert instructions[0x20E052].operands[1].imm == DEFAULT_BLOCK_MODE
    assert rip_target(instructions[0x20E06A], 0) == BLOCK_MODE
    assert instructions[0x20E8EB].operands[1].imm == DEFAULT_SMALL_THRESHOLD
    assert rip_target(instructions[0x20E8EB], 0) == SMALL_THRESHOLD
    table = struct.unpack("<2Q", read_rva(image, SMALL_TSP_TABLE, 16))
    assert tuple(entry - image.OPTIONAL_HEADER.ImageBase for entry in table) == (SOLVE, RELEASE)
    for site, mnemonic, operand in (
        (0x331E7F, "call", "0x330390"), (0x3306CB, "call", "qword ptr [rax]"),
        (0x3306F7, "call", "0x2c3420"), (0x331E90, "lock inc", "qword ptr [rax]"),
        (0x3320CC, "mov", "byte ptr [rsi + 0x29], 1"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operand), (hex(site), inst.mnemonic, inst.op_str)
    return dict(ranges=ranges, support_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                              for start, end in SUPPORT},
                defaults=dict(mode=DEFAULT_BLOCK_MODE, precise_tsp_max_blocks=DEFAULT_SMALL_THRESHOLD),
                components=["inline-late-cfg.json", "precise-tsp.json", "layout-modes.json"],
                synthetic_inputs=["decoded caller and callee, varied branch profiles and instruction lengths",
                                  "local assembler state, runtime allocation, fill and copy"])


class InlineProfileLayoutProbe(InlineLateCFGProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((SMALL_TSP_TABLE, SMALL_TSP_TABLE + 16),), UC_PROT_READ, reuse_pages=True)
        self.machine.mem_map(BLOCK_MODE & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(SMALL_TSP_TABLE, "2Q", SOLVE, RELEASE)
        for site in (SOLVE, INSTALL, RELEASE):
            self.machine.hook_add(UC_HOOK_CODE, self.record_layout_call, begin=site, end=site)
        self.put(BLOCK_MODE, "B", DEFAULT_BLOCK_MODE)
        self.put(SMALL_THRESHOLD, "I", DEFAULT_SMALL_THRESHOLD)
        self.put(BRANCH_CLUSTERS, "B", 0)
        self.put(REORDER_DIAGNOSTICS, "I", 0)

    def fill(self, uc, address, size, data):
        result, byte, length = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8))
        assert length < self.max_allocation_size
        uc.mem_write(result, bytes((byte & 0xFF,)) * length)
        uc.reg_write(UC_X86_REG_RAX, result)

    def record_layout_call(self, uc, address, size, data):
        self.layout_calls.append(address)

    def reorder(self, inlined):
        graph = Graph(0, tuple(Block(i, successors=tuple(Edge(target, EdgeKind.TAKEN, hits, misses)
                              for target, hits, misses in edges)) for i, (_, _, edges, _) in enumerate(inlined)))
        chosen, changed = self.run_reorder(inlined)
        assert self.layout_calls == [SOLVE, INSTALL, RELEASE]
        assert chosen == precise_tsp_order(graph)
        return chosen, changed

    def run_reorder(self, original_graph, *, instruction_limit=160_000, expected_graph=None):
        owned = self.pointer_vector(self.caller + 0x3E0)
        original = self.pointer_vector(self.caller + 0x410)
        assert original == owned and len(owned) == len(original_graph)
        assert self.describe_graph(owned, ()) == original_graph
        callback, stats = self.reserve(0x20), self.reserve(8)
        self.put(callback, "2Q", self.context, stats)
        original_fragments, = self.get(self.caller + 0x400, "Q")
        allocations = self.allocations.copy()
        self.layout_calls = []
        self.call(REORDER, ((UC_X86_REG_RCX, callback), (UC_X86_REG_RDX, self.caller)), count=instruction_limit)
        fragments, count, capacity = self.get(self.caller + 0x400, "Q2I")
        assert count == 1
        if fragments != original_fragments:
            del allocations[original_fragments]
            allocations[fragments] = capacity * 8
        assert self.allocations == allocations
        ordered = self.pointer_vector(self.caller + 0x410)
        chosen = tuple(owned.index(block) for block in ordered)
        assert self.pointer_vector(self.caller + 0x3E0) == owned
        assert self.describe_graph(owned, ()) == (original_graph if expected_graph is None else expected_graph)
        changed = int(ordered != original)
        assert self.get(stats, "Q") == (changed,) and self.get(self.caller + 0x29, "B") == (changed,)
        assert tuple(self.get(block + 0xA4, "I")[0] for block in ordered) == tuple(range(len(owned)))
        return chosen, changed


def compare(image):
    probe, encoder, fixups, padding = InlineProfileLayoutProbe(image), EmissionProbe(image), BranchFixupProbe(image), BlockAlignmentProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, witnesses, distinct_orders = Counter(), [], set()
    digest = hashlib.sha256()
    edge_counts = ((13, UNKNOWN_COUNT), (UNKNOWN_COUNT, 13), (0, 0), (4, 30), (30, 4), (13, 13))
    for profile, call_count, prefix in product(edge_counts, (100, 1001, 9000), (1, 9, 16)):
        inlined = probe.inline_caller(call_count, prefix, profile)
        chosen, changed = probe.reorder(inlined)
        graph, survivors, actual, removed = probe.repair_and_align(inlined)
        code, blocks, profiles = encode_inputs(graph, encoder, probe.opcodes)
        decisions = select_block_alignments(profiles, 100, 1.0, True)
        assert actual == tuple(row or (1, 0) for row in decisions)
        aligned = tuple(block._replace(alignment=boundary, optional_alignment=bool(limit))
                        for block, (boundary, limit) in zip(blocks, actual, strict=True))
        binary, branches, pad_bytes = emit(aligned, code, fixups, padding, decoder)
        distinct_orders.add(chosen)
        totals.update(functions=1, reordered=changed, forwarded_blocks=removed,
                      branch_targets=len(branches), padding_bytes=pad_bytes, encoded_bytes=len(binary))
        digest.update(bytes(chosen) + len(binary).to_bytes(4, "little") + binary)
        if call_count == 9000 and prefix == 9:
            witnesses.append(dict(callee_edge_counts=profile, selected_block_order=chosen, final_order=survivors,
                                  branch_targets=branches, bytes=binary.hex()))
    assert len(distinct_orders) > 1
    return dict(totals=dict(totals), distinct_block_orders=len(distinct_orders), result_sha256=digest.hexdigest(), witnesses=witnesses)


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
