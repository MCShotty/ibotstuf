"""Replay late branch repair, normalization, alignment and emission after native inlining."""

import argparse
from collections import Counter
import hashlib
from itertools import permutations, product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.alignment import AlignmentBlock, AlignmentOptions, select_block_alignments
from ibot.reference.control_flow import Block as CFGBlock, Edge, EdgeKind, Graph, normalize
from .audit_intel_aligned_branch_layout import model as predict_layout
from .audit_intel_block_alignment import DEFAULT_THRESHOLD, DESCRIPTOR, BlockAlignmentProbe
from .audit_intel_block_alignment_selection import CODE as ALIGNER_CODE, OPTION_SITES, WORKER as ALIGN_BLOCKS
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_branch_layout import Block, Branch
from .audit_intel_early_cfg import NativeEarlyCFG
from .audit_intel_function_data_emission import IMAGE_BASE, LAYOUT_BASE
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_multiblock import CALLER_NOP, DEFAULT_EDGE_COUNTS, CloneProfile, InlineMultiblockProbe, expected_graph
from .audit_intel_ntstore_loop import RANGES as REPAIR_SUPPORT
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_lowering_branches import METHODS as REPAIR_METHODS, REPAIR
from .audit_intel_x86_emission import EMIT_CONTEXT, ENCODER, EXPRESSION_ARENA, EmissionProbe, initialize_encoder
from .audit_intel_x86_shortening import SUBTARGET, VTABLE, map_ranges


FIX_BRANCHES, NORMALIZE_CALLBACK = 0x331480, 0x332680
RANGES = {
    "run_branch_fixup_pass": (FIX_BRANCHES, 0x33155E),
    "branch_fixup_function_admission": (0x300ED0, 0x300F27),
    "branch_fixup_mode_test": (0x56ED40, 0x56ED63),
    "normalize_worker_callback": (NORMALIZE_CALLBACK, 0x332689),
    **{name: REPAIR_SUPPORT[name] for name in (
        "invert_branch_and_swap_edges", "can_invert_branch", "reverse_branch_condition_and_target",
        "swap_successors_and_counts", "dynamic_branch_predicate", "read_default_condition",
        "reverse_condition", "read_x86_condition", "is_x86_jcc_opcode",
        "insert_instruction", "copy_instruction", "move_instruction",
    )},
}
MODE_FLAGS = (0x2218668, 0x2217370, 0x2218260)
CONDITIONS = {4: "je", 5: "jne"}
BUILDER_METHODS = {**REPAIR_METHODS, VTABLE + 0x940: RANGES["read_x86_condition"][0],
                   VTABLE + 0x920: RANGES["reverse_condition"][0]}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x3314B7, "call", "0x300ed0"), (0x3314C0, "cmp", "byte ptr [rbx + 0x120], 0"),
        (0x3314CD, "call", "0x2a71b0"), (0x332684, "jmp", "0x32fe80"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), (hex(site), inst.mnemonic, inst.op_str)
    for slot, target in BUILDER_METHODS.items():
        assert int.from_bytes(read_rva(image, slot, 8), "little") == image.OPTIONAL_HEADER.ImageBase + target
    return dict(ranges=ranges, components=["inline-multiblock.json", "early-cfg.json", "block-alignment-selection.json",
                                          "aligned-branch-layout.json", "branch-fixup.json"],
                synthetic_inputs=["decoded caller and callee, profile counts, and supplied final layout order",
                                  "local assembler state, allocation and uncontended locks"])


class InlineLateCFGProbe(NativeEarlyCFG, InlineMultiblockProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_early_cfg(image)
        initialize_encoder(self, image)
        map_ranges(self.machine, image, (*RANGES.values(), *ALIGNER_CODE.values()),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for page in {flag & -0x1000 for flag in MODE_FLAGS}:
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        map_ranges(self.machine, image, ((0x1753EF8, 0x1753EFC), (0x39DF10, 0x39DF50)), UC_PROT_READ, reuse_pages=True)
        for slot, target in BUILDER_METHODS.items():
            self.put(slot, "Q", target)
        for worker in (REPAIR, NORMALIZE_CALLBACK, ALIGN_BLOCKS):
            self.machine.hook_add(UC_HOOK_CODE, self.record_worker, begin=worker, end=worker)

    def record_worker(self, uc, address, size, data):
        register = UC_X86_REG_RCX if address == REPAIR else UC_X86_REG_RDX
        assert uc.reg_read(register) == self.caller
        self.workers.append(address)

    def inline_caller(self, count, prefix_size, edge_counts=DEFAULT_EDGE_COUNTS, *,
                      entry=40, clone_profile=CloneProfile(), caller_count=100):
        self.workers = []
        rows, cursor, registered, cfi = self.multiblock(mode="reuse", tail=False, host_quality=1.0, callee_quality=1.0,
                                                     count=count, entry=entry, prefix=(CALLER_NOP,) * prefix_size,
                                                     edge_counts=edge_counts, clone_profile=clone_profile, caller_count=caller_count)
        expected, expected_cursor, expected_registered, expected_cfi = expected_graph(
            "reuse", False, 1.0, 1.0, count, entry, edge_counts, clone_profile,
        )
        first = (expected[0][0], (CALLER_NOP,) * prefix_size + expected[0][1][1:], *expected[0][2:])
        assert (rows, cursor, registered, cfi) == ((first, *expected[1:]), expected_cursor, expected_registered, expected_cfi)
        return rows

    def optimize(self, layout, count, prefix_size):
        rows = self.inline_caller(count, prefix_size)
        owned = self.pointer_vector(self.caller + 0x3E0)
        order_storage, = self.get(self.caller + 0x410, "Q")
        self.put(order_storage, "4Q", *(owned[i] for i in layout))
        for ordinal, i in enumerate(layout):
            self.put(owned[i] + 0xA4, "I", ordinal)
        return self.repair_and_align(rows)

    def repair_and_align(self, rows):
        self.put(self.caller + 0xF8, "B", 1)
        self.put(self.context + 0x3B0, "Q", ENCODER)
        self.put(self.context + 0x3D0, "Q", SUBTARGET)
        self.put(EMIT_CONTEXT + 0xE8, "2Q", EXPRESSION_ARENA, EXPRESSION_ARENA + 0x400)
        target = self.reserve(0x40)
        self.put(target + 0x20, "I", 0x26)
        self.put(self.context + 0x380, "Q", target)
        jump_tables = self.reserve(0x40)
        put_address_tree(self, jump_tables, ())
        self.put(self.caller + 0x3A8, "Q", jump_tables)
        owned = self.pointer_vector(self.caller + 0x3E0)
        layout = tuple(owned.index(block) for block in self.pointer_vector(self.caller + 0x410))
        assert tuple(self.get(owned[i] + 0xA4, "I")[0] for i in layout) == tuple(range(len(owned)))
        for block in owned:
            self.put(block + 0xC1, "B", 1)
            self.put(block + 0x90, "2I", 1, 0)

        result = self.reserve(8)
        self.put(result, "Q", 1)
        returned = self.call(FIX_BRANCHES, ((UC_X86_REG_RDX, result), (UC_X86_REG_R8, self.context)), count=100_000)
        assert returned == result and self.get(result, "Q") == (0,) and self.workers == [REPAIR]
        repaired = self.describe_graph(owned, ())
        for (old_count, _, old_edges, old_preds), (new_count, _, new_edges, new_preds) in zip(rows, repaired, strict=True):
            assert (new_count, sorted(new_edges), new_preds) == (old_count, sorted(old_edges), old_preds)

        stats, normalizer = self.reserve(0x20), self.reserve(0x10)
        self.put(normalizer + 8, "Q", stats)
        self.call(NORMALIZE_CALLBACK, ((UC_X86_REG_RCX, normalizer), (UC_X86_REG_RDX, self.caller)), count=100_000)
        normalized = self.pointer_vector(self.caller + 0x410)
        survivor_ids = tuple(owned.index(address) for address in normalized)
        expected_repair = normalize(Graph(0, tuple(
            CFGBlock(i, tuple(row.opcode for row in repaired[i][1]),
                     tuple(Edge(dst, EdgeKind.FALLTHROUGH, hits, misses) for dst, hits, misses in repaired[i][2]))
            for i in layout
        )))
        assert survivor_ids == tuple(row.label for row in expected_repair.graph.blocks)
        removed, duplicates = self.get(stats + 0x10, "2Q")
        assert removed == len(expected_repair.forwarded) == len(owned) - len(normalized) and duplicates == 0
        assert self.workers == [REPAIR, NORMALIZE_CALLBACK] + [REPAIR] * bool(removed)
        graph = self.describe_graph(normalized, ())
        for native, expected_block in zip(graph, expected_repair.graph.blocks, strict=True):
            expected_edges = sorted((edge.target, edge.samples, edge.misses) for edge in expected_block.successors)
            assert sorted((survivor_ids[dst], hits, misses) for dst, hits, misses in native[2]) == expected_edges

        stats = self.reserve(0x48)
        for (_, option, _, _), value in zip(OPTION_SITES, AlignmentOptions(), strict=True):
            self.put(option, "I", value)
        self.call(ALIGN_BLOCKS, ((UC_X86_REG_RCX, stats), (UC_X86_REG_RDX, self.caller), (UC_X86_REG_R8, 0)), count=70_000)
        assert self.workers[-1] == ALIGN_BLOCKS and not self.locked
        alignments = tuple(self.get(block + 0x90, "2I") for block in normalized)
        assert self.get(stats + 0x40, "Q") == (int(any(boundary > 1 for boundary, _ in alignments)),)
        return graph, survivor_ids, alignments, removed


def encode_rows(instructions, encoder, opcodes):
    for row in instructions:
        operands = tuple((kind, EXPRESSION if kind == SYMBOL else value) for kind, value in row.operands)
        opcode = opcodes[row.opcode]
        encoder.set_instruction(opcode, operands)
        data, fixup = encoder.encode()
        yield row, opcode, data, fixup


def encode_inputs(graph, encoder, opcodes):
    encoded, blocks, profile = [], [], []
    preceding = None
    for index, (count, instructions, edges, _) in enumerate(graph):
        code, branches, sizes = bytearray(), [], []
        for row, _, data, fixup in encode_rows(instructions, encoder, opcodes):
            sizes.append(len(data))
            if fixup:
                target, = (value for kind, value in row.operands if kind == SYMBOL)
                assert target in {edge[0] for edge in edges}
                conditional = row.opcode.startswith("JCC_")
                assert conditional or row.opcode.startswith("JMP_")
                condition = next(value for kind, value in row.operands if kind == IMMEDIATE) if conditional else 4
                branches.append(Branch(0 if conditional else 1, target, fixup.kind == 6, condition))
            else:
                assert not branches, (index, row, instructions)
                code.extend(data)
        if branches and branches[0].kind == 0:
            assert len(branches) == 1 or (len(branches) == 2 and branches[1].kind == 1)
            targets = (branches[0].target, branches[1].target if len(branches) == 2 else index + 1)
        elif branches:
            assert len(branches) == 1
            targets = (branches[0].target,)
        elif instructions and instructions[-1].opcode == "RET64":
            targets = ()
        else:
            targets = (index + 1,)
        assert targets == tuple(dst for dst, _, _ in edges), (index, targets, edges)
        incoming = next((hits for dst, hits, _ in preceding if dst == index), None) if preceding is not None else None
        profile.append(AlignmentBlock(count, tuple(sizes), incoming))
        blocks.append(Block(len(code), tuple(branches)))
        encoded.append(bytes(code))
        preceding = edges
    return tuple(encoded), tuple(blocks), tuple(profile)


def emit(blocks, encoded, fixups, padding, decoder, *, image_base=IMAGE_BASE):
    fixed, changes, layout = fixups.fix_branches(blocks, prefix=0, fragment_offset=0, image_base=image_base)
    expected_layout, expected_pad, expected_changes, _ = predict_layout(blocks)
    assert (layout, changes) == (expected_layout, expected_changes)
    payload, branch_cases, pad_bytes = bytearray(), [], 0
    patches = iter(fixed)
    for block, code, (size, offset, _), (gap, _) in zip(blocks, encoded, layout, expected_pad, strict=True):
        assert offset - len(payload) == gap
        padding.put(DESCRIPTOR + 4, "2I", block.alignment, gap)
        payload.extend(padding.pad(len(payload), threshold=DEFAULT_THRESHOLD, reserved=0))
        pad_bytes += gap
        assert len(payload) == offset
        payload.extend(code)
        for branch in block.branches:
            data, address, target, _, kind = next(patches)
            assert address == LAYOUT_BASE + len(payload) and target == LAYOUT_BASE + layout[branch.target][1]
            instruction, = decoder.disasm(data, address)
            assert instruction.mnemonic == (CONDITIONS[branch.condition] if kind == 0 else "jmp")
            assert int(instruction.op_str, 16) == target
            branch_cases.append((address - LAYOUT_BASE, target - LAYOUT_BASE, instruction.mnemonic))
            payload.extend(data)
        assert len(payload) == offset + size
    assert next(patches, None) is None
    return bytes(payload), tuple(branch_cases), pad_bytes


def compare(image):
    probe, encoder, fixups, padding = InlineLateCFGProbe(image), EmissionProbe(image), BranchFixupProbe(image), BlockAlignmentProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, witnesses = Counter(), []
    digest = hashlib.sha256()
    for order, count, prefix in product(permutations((1, 2, 3)), (100, 1000, 1001, 9000), (1, 7, 9, 16)):
        graph, survivors, actual, removed = probe.optimize((0, *order), count, prefix)
        code, blocks, profile = encode_inputs(graph, encoder, probe.opcodes)
        decisions = select_block_alignments(profile, 100, 1.0, True)
        assert actual == tuple(row or (1, 0) for row in decisions)
        aligned = tuple(block._replace(alignment=boundary, optional_alignment=bool(limit))
                        for block, (boundary, limit) in zip(blocks, actual, strict=True))
        binary, branches, pad_bytes = emit(aligned, code, fixups, padding, decoder)
        totals.update(functions=1, blocks_forwarded=removed, branch_targets=len(branches),
                      alignment_requests=sum(row is not None for row in decisions), padding_bytes=pad_bytes,
                      encoded_bytes=len(binary))
        digest.update(len(binary).to_bytes(4, "little") + binary)
        if count == 9000 and prefix == 9:
            witnesses.append(dict(input_layout=(0, *order), kept=survivors, block_alignments=actual,
                                  branch_targets=branches, bytes=binary.hex()))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
