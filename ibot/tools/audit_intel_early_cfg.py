"""Replay Intel's NOP removal, empty-block forwarding, and layout compaction."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import Block, Edge, EdgeKind, Graph, UNKNOWN_COUNT, normalize, remove_nops
from .audit_intel_ext_tsp_inputs import RANGES as EXT_TSP_RANGES
from .audit_intel_icp_call_candidates import RANGES as CALL_RANGES
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_heap import RANGES as HEAP_RANGES
from .audit_intel_inline_multiblock import InlineMultiblockProbe
from .audit_intel_inline_pipeline import MOV, NOOP, RET
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_split_branch_sizing import METHODS as BRANCH_METHODS, RANGES as BRANCH_RANGES
from .audit_intel_split_function_order import COOKIE, RANGES as ORDER_RANGES
from .audit_intel_split_pipeline import ITERATOR_VTABLE, RANGES as PIPELINE_RANGES, SplitMeasurementProbe
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


NORMALIZE, REMOVE_NOPS, NOP_TEST = 0x32FE80, 0x332790, 0x39BA10
RANGES = {
    "normalize_function": (NORMALIZE, 0x330043),
    "remove_nops": HEAP_RANGES["nop_worker"],
    "x86_nop_classifier": (NOP_TEST, 0x39BA17),
    "x86_nop_opcode_test": (0x308C50, 0x308C74),
    "look_at_jump_table_transfer": (0x2C5C60, 0x2C5D1F),
    **{name: CALL_RANGES[name] for name in ("jump_table_address_annotation", "locate_jump_table")},
    "read_incoming_edge_profile": (0x2C4300, 0x2C4370),
    "replace_successor_and_profile": (0x2C4800, 0x2C48E6),
    "remove_invalid_owned_blocks": (0x29D5E0, 0x29DB3E),
    "prepare_invalid_block_set": (0x2AA260, 0x2AA310),
    "compact_physical_layout": (0x2C3120, 0x2C3415),
    "find_first_removed_layout_block": (0x2C3A70, 0x2C3B92),
    "collapse_duplicate_successors": (0x2C4C30, 0x2C4D92),
    "measure_removed_code_size": EXT_TSP_RANGES["sum_instruction_sizes"],
    "check_stack_cookie": ORDER_RANGES["check_stack_cookie"],
    **{name: PIPELINE_RANGES[name] for name in (
        "find_and_normalize_fallthroughs", "analyze_decoded_block_branches", "analyze_x86_branches",
        "classify_terminator", "find_layout_successor", "find_layout_block",
        "decrement_instruction_iterator", "compare_instruction_iterators", "read_instruction_iterator",
        "release_instruction_iterator", "x86_descriptor_terminator",
    )},
    **{name: BRANCH_RANGES[name] for name in ("append_terminator", "build_short_jump")},
}
METHODS = ((0xF8, NOP_TEST), (0xF0, 0x30E2F0), (0x700, 0x3A2BA0), (0x800, BRANCH_METHODS[VTABLE][0x800]))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    base = image.OPTIONAL_HEADER.ImageBase
    for slot, rva in METHODS:
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8))[0] == base + rva
    for site, mnemonic, operands in (
        (0x332817, "call", "qword ptr [rax + 0xf8]"), (0x32FEE3, "call", "0x2c5210"),
        (0x32FF4F, "call", "0x2c4300"), (0x32FF69, "call", "0x2c4800"),
        (0x32FFB7, "call", "0x29d5e0"), (0x33001C, "call", "0x2a71b0"),
        (0x29D915, "call", "0x2c3120"), (0x29D9FC, "inc", "dword ptr [rbx + 8]"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, builder_methods=METHODS, fixtures=["decoded x86 CFGs, layout and branch profiles",
                                                                 "allocation, copy and temporary label services"])


class NativeEarlyCFG:
    def install_early_cfg(self, image):
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((COOKIE, COOKIE + 8), (ITERATOR_VTABLE, ITERATOR_VTABLE + 48), (0x308C74, 0x308C90)),
                   UC_PROT_READ, reuse_pages=True)
        for slot, target in METHODS:
            self.put(VTABLE + slot, "Q", target)
        SplitMeasurementProbe.install_branch_iterators(self, image)

    def normalize_native(self, function, run_nop_removal):
        statistics, options = self.reserve(0x20), self.reserve(0x10)
        self.put(options + 8, "Q", statistics)
        if run_nop_removal:
            self.call(REMOVE_NOPS, ((UC_X86_REG_RCX, options), (UC_X86_REG_RDX, function)), count=60_000)
        changed, = self.get(statistics + 0x10, "Q")
        self.put(statistics + 0x10, "Q", 0)
        self.call(NORMALIZE, ((UC_X86_REG_RCX, statistics), (UC_X86_REG_RDX, function)), count=350_000)
        removed, duplicates = self.get(statistics + 0x10, "2Q")
        return changed, removed, duplicates


class EarlyCFGProbe(NativeEarlyCFG, InlineMultiblockProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_early_cfg(image)

    def graph(self, padding, move, protected, nop_removal, detached):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.locked, self.new_labels = False, []
        self.context, self.mc_context, function = (self.reserve(n) for n in (0x480, 0x800, 0x500))
        self.put(self.context + 0x3E8, "Q", BUILDER)
        self.put(self.context + 0x360, "Q", self.mc_context)
        self.put(self.mc_context + 0xB8, "Q", self.reserve(0x40))
        expressions = self.reserve(0x400)
        self.put(self.mc_context + 0xE8, "2Q", expressions, expressions + 0x400)
        labels = tuple(self.reserve(0x28) for _ in range(padding + 3 + int(detached)))
        blocks = self.setup_function(function, labels, 100, 1.0)
        jump_tables = self.reserve(0x40)
        put_address_tree(self, jump_tables, ())
        self.put(function + 0x3A8, "Q", jump_tables)
        fragment, = self.pointer_vector(function + 0x400)
        self.put(fragment, "Q", function + 0x400)
        instructions = (
            (MOV,), *((MOV._replace(location=100 + i),) if i == move else (NOOP._replace(location=100 + i),) * (i + 1)
                      for i in range(padding)),
            (MOV._replace(location=55),), (RET,), *([()] if detached else []),
        )
        for block, code in zip(blocks, instructions, strict=True):
            self.put(block + 0xC1, "B", 1)
            self.write_block_code(block, code, 0)
        if protected >= 0:
            self.put(blocks[protected + 1] + 0xB0, "B", 1)
        reference_blocks = []
        for i, (block, code) in enumerate(zip(blocks, instructions, strict=True)):
            if i < padding + 2:
                count = UNKNOWN_COUNT if i == 1 else 100 - 12 * i
                self.add_edge(block, blocks[i + 1], count, 2 + i)
                outgoing = (Edge(i + 1, EdgeKind.FALLTHROUGH, samples=count, misses=2 + i),)
            else:
                outgoing = ()
            reference_blocks.append(Block(i, tuple("nop" if row.opcode == "NOOP" else row.opcode.lower() for row in code), outgoing))
        anchors = frozenset((protected + 1,)) if protected >= 0 else frozenset()
        reference = Graph(0, tuple(reference_blocks), anchors)
        if nop_removal:
            reference = remove_nops(reference)
        model = normalize(reference)
        changed, removed, duplicates = self.normalize_native(function, nop_removal)
        owned = self.pointer_vector(function + 0x3E0)
        ordered = self.pointer_vector(function + 0x410)
        assert ordered == owned
        assert self.get(fragment + 0x10, "I") == (len(ordered),)
        survivors = tuple(blocks.index(block) for block in owned)
        assert survivors == tuple(block.label for block in model.graph.blocks)
        retired = self.pointer_vector(function + 0x3F0)
        assert retired == tuple(block for block in blocks if block not in owned)
        assert removed == len(retired) and duplicates == 0 and not self.locked
        expected_changed = int(nop_removal and padding > int(move >= 0))
        assert changed == expected_changed
        for position, (block, expected) in enumerate(zip(owned, model.graph.blocks, strict=True)):
            assert self.get(block + 0xA0, "2I") == (position, position)
            rows = self.read_block_code(block)
            opcodes = tuple("nop" if row.opcode == "NOOP" else row.opcode.lower() for row in rows)
            assert opcodes == expected.mnemonics
            targets = self.pointer_vector(block + 0x28)
            edge_profile, edge_count = self.get(block + 0x38, "QI")
            assert edge_count == len(targets) == len(expected.successors)
            actual_edges = tuple((blocks.index(target), *self.get(edge_profile + 16 * i, "2Q")) for i, target in enumerate(targets))
            assert actual_edges == tuple((edge.target, edge.samples, edge.misses) for edge in expected.successors)
            incoming = self.pointer_vector(block + 0x18)
            model_preds = tuple(candidate.label for candidate in model.graph.blocks
                                if any(edge.target == expected.label for edge in candidate.successors))
            assert tuple(blocks.index(pred) for pred in incoming) == model_preds
        return survivors, changed, removed, len(model.forwarded), len(model.pruned_dangling)


def compare(image):
    probe = EarlyCFGProbe(image)
    totals, witnesses = Counter(), []
    for padding in range(1, 5):
        for nop_removal, move, protected, detached in product((False, True), range(-1, padding), range(-1, padding), (False, True)):
            survivors, changed, removed, forwarded, pruned = probe.graph(padding, move, protected, nop_removal, detached)
            totals.update(cases=1, removed_blocks=removed, forwarded_blocks=forwarded, detached_blocks=pruned,
                          nop_modified_functions=changed, surviving_layout_slots=len(survivors))
            if padding == 3 and protected == -1 and detached and move in (-1, 1):
                witnesses.append(dict(nop_removal=nop_removal, mov_padding_index=move, survivors=survivors, removed=removed))
    return dict(comparisons=dict(totals), layout_witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
