"""Follow finalized profiles into the original small-function layout and branch repair."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn import x86_const as x86

from ibot.reference.block_order import precise_tsp_order
from ibot.reference.control_flow import Block, Edge, EdgeKind, Graph
from .audit_intel_aligned_branch_layout import model as predict_layout
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_branch_fixup import CHECK_QUEUE, RESOLVE, BranchFixupProbe
from .audit_intel_icp_jump_validation import BC
from .audit_intel_inline_clone_worker import NativeInlineClone
from .audit_intel_inline_late_cfg import BUILDER_METHODS, REPAIR, RANGES as REPAIR_RANGES, emit, encode_inputs
from .audit_intel_inline_multiblock import NativeInlineBlocks
from .audit_intel_inline_profile_layout import (
    INSTALL, RELEASE, REORDER, REORDER_DIAGNOSTICS, SOLVE, InlineProfileLayoutProbe, RANGES as LAYOUT_RANGES, SUPPORT,
)
from .audit_intel_interprocedural_references import FRAGMENT, NORMAL
from .audit_intel_layout_modes import (
    BLOCK_MODE, BRANCH_CLUSTERS, DEFAULT_BLOCK_MODE, DEFAULT_SMALL_THRESHOLD, SMALL_THRESHOLD, SMALL_TSP_TABLE,
)
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_precise_tsp import ZERO_MEMORY
from .audit_intel_secondary_entry_cfg import CASES
from .audit_intel_secondary_entry_finalization import FinalProfileProbe, check_finalizer, check_normalizer
from .audit_intel_secondary_entry_normalization import NOP_ENTRY
from .audit_intel_secondary_entry_ordinals import ORDINAL
from .audit_intel_split_branch_sizing import LOCK, UNLOCK
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_intel_x86_shortening import map_ranges


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, {
        **LAYOUT_RANGES, **REPAIR_RANGES, "check_pending_fixup_index": (CHECK_QUEUE, RESOLVE),
    })
    for site, operands in (
        (0x331E7F, "0x330390"), (0x3306CB, "qword ptr [rax]"), (0x3306F7, hex(INSTALL)),
        (0x3314CD, hex(REPAIR)), (0x2AD164, "qword ptr [rax + 0x910]"), (0x157A98, "0x158dcb"),
    ):
        assert code[site].op_str == operands, hex(site)
    return ranges


class ProfileLayoutProbe(FinalProfileProbe):
    pointer_vector = FinalProfileProbe.vector
    read_block_code = NativeInlineClone.read_block_code
    describe_graph = NativeInlineBlocks.describe_graph
    fill = InlineProfileLayoutProbe.fill

    def __init__(self, image):
        super().__init__(image)
        services = ((ZERO_MEMORY, self.fill), (LOCK, self.expression_lock), (UNLOCK, self.expression_lock))
        spans = (*LAYOUT_RANGES.values(), *REPAIR_RANGES.values(), *SUPPORT, *((site, site + 1) for site, _ in services))
        map_ranges(self.machine, image, spans, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((SMALL_TSP_TABLE, SMALL_TSP_TABLE + 16), (0x39DF10, 0x39DF50)),
                   UC_PROT_READ, reuse_pages=True)
        self.put(SMALL_TSP_TABLE, "2Q", SOLVE, RELEASE)
        for slot, method in BUILDER_METHODS.items():
            self.put(slot, "Q", method)
        if not any(start <= BLOCK_MODE <= end for start, end, _ in self.machine.mem_regions()):
            self.machine.mem_map(BLOCK_MODE & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(BLOCK_MODE, "B", DEFAULT_BLOCK_MODE)
        self.put(SMALL_THRESHOLD, "I", DEFAULT_SMALL_THRESHOLD)
        self.put(BRANCH_CLUSTERS, "B", 0)
        self.put(REORDER_DIAGNOSTICS, "I", 0)
        for site, service in services:
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, service, begin=site, end=site)
        for site in (SOLVE, INSTALL, RELEASE):
            self.machine.hook_add(UC_HOOK_CODE, self.record_layout, begin=site, end=site)

    def record_layout(self, _vm, site, _size, _data):
        self.layout_calls.append(site)

    def expression_lock(self, vm, site, _size, _data):
        assert vm.reg_read(x86.UC_X86_REG_RCX) == BC + 0x368 and self.locked == (site == UNLOCK)
        self.locked = site == LOCK
        vm.reg_write(x86.UC_X86_REG_RAX, 0)

    def expected_layout(self, graph, state):
        return precise_tsp_order(graph), [SOLVE, INSTALL, RELEASE]

    def order_blocks(self, state):
        owner = self.active_owner
        owned = self.vector(owner + 0x3E0)
        assert owned == self.vector(owner + 0x410)
        before = self.describe_graph(owned, ())
        graph_blocks = []
        for row in state["blocks"]:
            edges = tuple(Edge(dst, EdgeKind.TAKEN, weight, miss) for dst, weight, miss in row["successors"])
            graph_blocks.append(Block(row["start"], successors=edges))
        expected, calls = self.expected_layout(Graph(0, tuple(graph_blocks)), state)
        callback, stats = self.reserve(0x20), self.reserve(8)
        self.put(callback, "2Q", BC, stats)
        self.layout_calls = []
        self.call(REORDER, ((x86.UC_X86_REG_RCX, callback), (x86.UC_X86_REG_RDX, owner)), count=8_000_000)
        assert self.layout_calls == calls
        ordered = self.vector(owner + 0x410)
        order = tuple(self.get(block + 0x80, "I")[0] for block in ordered)
        assert order == expected
        assert self.get(stats, "Q") == self.get(owner + 0x29, "B") == (int(owned != ordered),)
        assert self.vector(owner + 0x3E0) == owned and self.describe_graph(owned, ()) == before
        assert tuple(self.get(b + 0xA4, "I")[0] for b in ordered) == tuple(range(len(ordered)))
        assert tuple(self.get(b + 0xA0, "I")[0] for b in owned) == tuple(range(len(owned)))
        return order, ordered

    def repair_blocks(self, ordered, requested):
        owner = self.active_owner
        owned = self.vector(owner + 0x3E0)
        before = self.describe_graph(owned, ())
        self.call(REPAIR, ((x86.UC_X86_REG_RCX, owner),), count=120_000)
        assert not self.locked and self.vector(owner + 0x410) == ordered
        for old, new in zip(before, self.describe_graph(owned, ()), strict=True):
            assert (old[0], sorted(old[2]), old[3]) == (new[0], sorted(new[2]), new[3])
        for ordinal, offset in enumerate(sorted(set(requested)), 1):
            assert self.invoke(ORDINAL, owner, self.labels[owner, offset][1]) == ordinal
        return self.describe_graph(ordered, ()), [self.get(b + 0x90, "2I") for b in ordered]

    def layout(self, state, requested):
        order, blocks = self.order_blocks(state)
        return order, *self.repair_blocks(blocks, requested)


CODE, STOP, STACK = 0x100000, 0x100800, 0x201000
REGISTERS = tuple(getattr(x86, "UC_X86_REG_" + name)
                  for name in "RAX RBX RCX RDX RBP RSI RDI R8 R9 R10 R11 R12 R13 R14 R15".split())


def run_function(body, starts, *, base=CODE, nested_returns=None):
    vm = Uc(UC_ARCH_X86, UC_MODE_64)
    vm.mem_map(base, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    vm.mem_write(base, body)
    vm.mem_map(STACK - 0x1000, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
    stack_data = bytes(range(32)) + STOP.to_bytes(8, "little") + bytes(range(32, 64))
    states = []
    for offset, flags, salt in product(starts, (0x202, 0x242), (0, 0xFEDCBA9876543210)):
        assert 0 <= offset < len(body)
        for i, reg in enumerate(REGISTERS, 1):
            vm.reg_write(reg, (0x11223344556677 * i) ^ salt)
        vm.mem_write(STACK - 32, stack_data)
        vm.reg_write(x86.UC_X86_REG_RSP, STACK)
        vm.reg_write(x86.UC_X86_REG_EFLAGS, flags)
        vm.emu_start(base + offset, STOP, count=32)
        assert vm.reg_read(x86.UC_X86_REG_RIP) == STOP and vm.reg_read(x86.UC_X86_REG_RSP) == STACK + 8
        expected_stack = bytearray(stack_data)
        if nested_returns and offset in nested_returns:
            expected_stack[24:32] = (base + nested_returns[offset]).to_bytes(8, "little")
        assert vm.reg_read(x86.UC_X86_REG_EFLAGS) == flags and vm.mem_read(STACK - 32, len(stack_data)) == expected_stack
        states.append(tuple(vm.reg_read(reg) for reg in REGISTERS))
    return states


def emit_and_check(probe, graph, order, alignments, body, requested, encoder, fixups, padding, disassembly):
    code, blocks, _ = encode_inputs(graph, encoder, probe.opcodes)
    aligned = tuple(block._replace(alignment=boundary, optional_alignment=bool(limit))
                    for block, (boundary, limit) in zip(blocks, alignments, strict=True))
    payload, branches, pad = emit(aligned, code, fixups, padding, disassembly)
    layout = predict_layout(aligned)[0]
    source_to_output = {offset: at for offset, (_, at, _) in zip(order, layout, strict=True)}
    entries = (0, *requested)
    baseline = run_function(body, entries)
    assert run_function(payload, [source_to_output[offset] for offset in entries]) == baseline
    return payload, branches, pad, source_to_output, baseline


def compare(image):
    probe, decoder = ProfileLayoutProbe(image), NativeX86Decoder(image)
    registers = {name: i for i, name in enumerate(decode_aliases(image)[0])}
    encoder, fixups, padding = EmissionProbe(image), BranchFixupProbe(image), BlockAlignmentProbe(image)
    disassembly = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    disassembly.detail = True
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    variants = ("empty", "secondary_only", "edges_only", "entries_and_edges", "high_entry", "unknown_misses")
    for case in (CASES[1], CASES[-1], NOP_ENTRY):
        name, body, offsets, _ = case
        for start, requested, variant, infer in product((NORMAL, FRAGMENT), ((), offsets[:1], offsets[:2]), variants, (False, True)):
            result = probe.run_profile(decoder, registers, disassembly, case, start, requested, variant, infer)
            check_finalizer(result, infer)
            check_normalizer(result, case, requested)
            order, graph, alignments = probe.layout(result["normalized"], requested)
            payload, branches, pad, source_to_output, baseline = emit_and_check(
                probe, graph, order, alignments, body, requested, encoder, fixups, padding, disassembly)
            changed = order != tuple(row["start"] for row in result["normalized"]["blocks"])
            totals.update(layouts=1, order_changed=int(changed), changed_bytes=int(payload != body),
                          semantic_comparisons=len(baseline), secondary_entry_comparisons=4 * len(requested),
                          resolved_branches=len(branches), empty_fixup_queues=int(not branches), padding_bytes=pad)
            record = dict(case=name, input_bytes=body.hex(), registered=requested, profile=variant, infer_fall_throughs=infer,
                          edge_weights=[row["successors"] for row in result["normalized"]["blocks"]],
                          physical_order=order, source_to_output=source_to_output, output_bytes=payload.hex(),
                          branch_offsets_and_conditions=branches, padding_bytes=pad)
            digest.update(repr((start, record, baseline)).encode("ascii"))
            if start == NORMAL and requested == offsets[:2] and (variant == "entries_and_edges" or
                    (case == CASES[1] and variant == "high_entry")):
                witnesses.append(record)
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
    result = dict(sha256=digest, ranges=observe(args.dll, image),
                  components=["secondary-entry-finalization.json", "inline-profile-layout.json", "inline-late-cfg.json", "branch-fixup.json"],
                  fixtures=["same CFG through raw profiling, normalization, default small-function layout callback and branch repair",
                            "separate original encoder, displacement and padding workers consume the selected instructions and block alignments",
                            "source and encoded functions run to return with supplied x64 registers and stack at primary and registered entries"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
