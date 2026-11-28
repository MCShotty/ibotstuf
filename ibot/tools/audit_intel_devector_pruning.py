"""Replay de-vectorization from loop selection through dominator edge cuts and CFG cleanup."""

import argparse
from collections import Counter
from dataclasses import dataclass
from functools import partial
import hashlib
from itertools import product
import json
from pathlib import Path

from capstone import CS_ARCH_X86, CS_GRP_JUMP, CS_MODE_64, Cs
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R14, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP,
    UC_X86_REG_RSP,
)

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.devectorization import dominator_cold_edge_index, one_sided_branch_index
from .audit_intel_devector_candidates import COLLECT, RANGES as COLLECT_RANGES
from .audit_intel_devector_zero_motion import ZeroMotionProbe
from .audit_intel_false_dep_callee_admission import RANGES as ENTRY_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_candidates import RANGES as SIZE_RANGES
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_multiblock import RANGES as CFG_RANGES
from .audit_intel_inline_schedule import RANGES as QUEUE_RANGES
from .audit_intel_mispredict_region_entry import MispredictRegionProbe
from .audit_intel_ntstore_loop import encode_graph
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_revector_admission import RANGES as DOMINATOR_RANGES
from .audit_intel_revector_pass import GET_LOOPS
from .audit_intel_vector_pairs import (
    CLASS_COUNT, COOKIE, METHODS, OPCODE_INDEX, OPCODE_TEXT, OPTIONS, REGISTER_INFO, REG_CLASS_TABLE,
    RANGES as PAIR_RANGES, TABLES, VectorPairProbe,
)
from .audit_intel_x86_emission import EMIT_CONTEXT, ENCODER, EXPRESSION_ARENA, EmissionProbe, initialize_encoder
from .audit_intel_x86_shortening import BUILDER, DESCRIPTORS, MC_INFO, OPCODE_COUNT, RETURN, SUBTARGET, VTABLE, map_ranges


AFTER_MOTION, CUT_EDGE, MARK_REACHABLE, RETIRE_DEAD, BEFORE_MERGE = 0x391811, 0x391AD8, 0x29D280, 0x29D5E0, 0x3918C3
PRINT_ABSTRACT = 0x220BC40
EDGE_LOG = (0x1FA6A38, 0x1FA6A5E)
RANGES = {
    **COLLECT_RANGES,
    "move_definitions_then_prune_dominator_edges": (0x39148A, BEFORE_MERGE),
    "cut_edge_and_log_labels": (CUT_EDGE, 0x391C55),
    "remove_reciprocal_edge": CFG_RANGES["take_continuation_edge"],
    "mark_reachable_blocks": (MARK_REACHABLE, RETIRE_DEAD),
    "finish_without_pruning": (0x3927A2, 0x392985),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert read_rva(image, EDGE_LOG[0], EDGE_LOG[1] - EDGE_LOG[0]) == b"IBOT-INFO: DeVector removed edge from "
    for site, mnemonic, operands in (
        (0x3915DE, "call", "0x392d50"), (0x391612, "call", "0x392e10"),
        (0x391853, "cmp", "qword ptr [rdi + 0x98], 0"), (0x391865, "call", "0x392d50"),
        (0x39186C, "jne", "0x391ad8"), (0x391ADE, "call", "0x2c4980"),
        (0x3918A2, "inc", "dword ptr [r12 + 0x10]"), (0x3918A7, "call", "0x2a71b0"),
        (0x3918AF, "call", "0x29d280"), (0x3918BE, "call", "0x29d5e0"),
        (0x29D33D, "je", "0x29d3af"), (0x29D355, "cmp", "byte ptr [rsi + 0xb0], al"),
        (0x29D4DA, "jne", "0x29d58b"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, stop_before_merging=BEFORE_MERGE,
                fixtures=["decoded CFG, loop membership and dominator tree", "symbols and assembler metadata",
                          "abstract-analysis constructors return null, optional printing disabled",
                          "runtime memory and lock services"])


@dataclass(frozen=True, slots=True)
class Fixture:
    counts: tuple[int, ...]
    rows: tuple[tuple[Row, ...], ...]
    edges: tuple[tuple[tuple[int, int, int], ...], ...]
    scalar: int
    vector_entry: int
    anchor: bool


def function_fixture(probe, profile, cold_taken, move, anchor, vector_count):
    head_count, entry_count, cold_edge, hot_edge = profile
    scalar, vector_entry = (2, 3) if cold_taken else (3, 2)
    rax, rcx, rdx = map(probe.reg, ("RAX", "RCX", "RDX"))
    xmm = tuple(probe.reg(f"XMM{i}") for i in range(3))
    ymm = tuple(probe.reg(f"YMM{i}") for i in range(3))
    operands = rcx, (IMMEDIATE, 1)
    zero = Row("MOV64ri32", 0x4100, (rax, (IMMEDIATE, 0)))
    def jcc(location, target):
        return Row("JCC_1", location, ((SYMBOL, target), (IMMEDIATE, 5)))

    def jump(location, target):
        return Row("JMP_1", location, ((SYMBOL, target),))

    counts = [100, head_count, 0, 0, vector_count, 30_000, 50]
    counts[scalar], counts[vector_entry] = 35_000, entry_count
    rows = [
        (Row("MOV64rr", 0x4000, (rdx, rcx)),),
        (*((zero,) if move else ()), Row("CMP64ri8", 0x4108, operands), jcc(0x4110, 3)),
        (), (),
        (Row("VADDPSYrr", 0x4400, ymm), Row("CMP64ri8", 0x4408, operands), jcc(0x4410, 4)),
        (Row("CMP64ri8", 0x4508, operands), jcc(0x4510, 1)),
        (Row("RET64", 0x4600),),
    ]
    rows[scalar] = (Row("VADDSSrr", 0x4200, xmm), Row("CMP64ri8", 0x4208, operands),
                    jcc(0x4210, scalar), jump(0x4218, 5))
    rows[vector_entry] = (jump(0x4300, 4),) if not cold_taken else ()
    cold, hot = (vector_entry, cold_edge, 7), (scalar, hot_edge, 6)
    edges = [
        ((1, 100, 0),), (cold, hot) if cold_taken else (hot, cold), (), (),
        ((4, 0, 0), (5, 0, 0)), ((1, 400, 3), (6, 50, 5)), (),
    ]
    edges[scalar] = ((scalar, 32_000, 4), (5, 100, 2))
    edges[vector_entry] = ((4, entry_count, 5),)
    return Fixture(tuple(counts), tuple(rows), tuple(edges), scalar, vector_entry, anchor)


class DevectorPruningProbe(ZeroMotionProbe):
    stop_site = BEFORE_MERGE

    def __init__(self, image):
        super().__init__(image)
        initialize_encoder(self, image)
        callbacks = (
            (GET_LOOPS, self.provide_loops), (0x81D070, self.defer_analysis), (0x821E80, self.defer_analysis),
            (0x172D390, partial(VectorPairProbe.length, self)), (0x17097D0, partial(VectorPairProbe.is_lower, self)),
        )
        code = (
            *RANGES.values(), *PAIR_RANGES.values(), *TABLES, (0x35F930, 0x35F9A4),
            DOMINATOR_RANGES["look_up_dominator_node"], ENTRY_RANGES["entry_symbol_for_label"],
            SIZE_RANGES["read_encoded_length_annotation"], QUEUE_RANGES["grow_deque"],
            QUEUE_RANGES["destroy_postorder_worklist"], (BEFORE_MERGE, BEFORE_MERGE + 7),
            *((address, address + 1) for address, _ in callbacks),
        )
        map_ranges(self.machine, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        data = ((COOKIE, COOKIE + 8), (0x1753750, 0x1753760), EDGE_LOG, (0x1EE30A8, 0x1EE30AC),
                (REG_CLASS_TABLE, REG_CLASS_TABLE + 32 * CLASS_COUNT), (OPCODE_TEXT, OPCODE_INDEX + OPCODE_COUNT * 4))
        map_ranges(self.machine, image, data, UC_PROT_READ, reuse_pages=True)
        self.put(REGISTER_INFO + 0x18, "Q", REG_CLASS_TABLE)
        self.put(BUILDER + 0x60, "Q", REGISTER_INFO)
        self.put(MC_INFO, "3Q", DESCRIPTORS, OPCODE_INDEX, OPCODE_TEXT)
        for slot, method in METHODS:
            self.put(VTABLE + slot, "Q", method)
        for address, callback in callbacks:
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        for address, callback in ((AFTER_MOTION, self.observe_motion), (CUT_EDGE, self.observe_cut),
                                  (RETIRE_DEAD, self.observe_pruning), (self.stop_site, self.stop_before_lowering)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def provide_loops(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.function
        assert self.get(self.function + 0xA8, "2Q") == (self.loop_info, self.tree)

    def defer_analysis(self, uc, address, size, data):
        assert self.allocations.pop(uc.reg_read(UC_X86_REG_RCX)) == (0xB0 if address == 0x81D070 else 0x48)
        assert uc.reg_read(UC_X86_REG_RDX) == self.context
        uc.reg_write(UC_X86_REG_RAX, 0)

    def observe_motion(self, uc, address, size, data):
        self.after_motion = self.snapshot()

    def observe_cut(self, uc, address, size, data):
        self.cuts.append(tuple(self.block_id(uc.reg_read(register)) for register in (UC_X86_REG_R14, UC_X86_REG_RDI)))

    def observe_pruning(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.function
        self.prune_result = uc.reg_read(UC_X86_REG_RDX)
        self.before_pruning = self.snapshot()
        owned = self.pointer_vector(self.function + 0x3E0)
        self.marked = tuple(self.block_id(block) for block in owned if self.get(block + 0xC1, "B")[0])

    def stop_before_lowering(self, uc, address, size, data):
        uc.emu_stop()

    def snapshot(self):
        owned = self.pointer_vector(self.function + 0x3E0)
        assert self.pointer_vector(self.function + 0x410) == owned
        assert tuple(self.get(block + 0xA0, "2I") for block in owned) == tuple((i, i) for i in range(len(owned)))
        return tuple(map(self.block_id, owned)), self.describe_graph(owned, ())

    def block_id(self, block):
        label = self.get(block + 0x70, "Q")[0]
        return self.labels.index(label) if label in self.labels else len(self.labels) + self.new_labels.index(label)

    def prepare_context(self):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.locked, self.new_labels, self.moved, self.cuts = False, [], [], []
        self.after_motion = self.before_pruning = self.marked = self.prune_result = None
        self.context, self.mc_context, self.state = (self.reserve(n) for n in (0x480, 0x800, 0x48))
        expressions, asm_info, branch_options, stream, log = (
            self.reserve(n) for n in (0x600, 0x40, 0x40, 0x40, 0x300)
        )
        self.put(self.context + 0x360, "Q", self.mc_context)
        self.put(self.context + 0x380, "Q", branch_options)
        self.put(self.context + 0x3B0, "Q", ENCODER)
        self.put(self.context + 0x3D0, "Q", SUBTARGET)
        self.put(self.context + 0x3E8, "2Q", BUILDER, REGISTER_INFO)
        self.put(self.context + 0x410, "Q", stream)
        self.put(stream + 0x10, "3Q", log, log + 0x300, log)
        self.put(self.mc_context + 0xB8, "Q", asm_info)
        self.put(self.mc_context + 0xE8, "2Q", expressions, expressions + 0x600)
        self.put(EMIT_CONTEXT + 0xE8, "2Q", EXPRESSION_ARENA, EXPRESSION_ARENA + 0x400)
        self.put(self.state + 0x10, "I", 7)
        return stream, log

    def prepare_graph(self, counts, rows, edges, *, named_symbols=False, spare=0):
        stream, log = self.prepare_context()
        self.function = self.reserve(0x500)
        blocks = self.prepare_blocks(counts, rows, edges, named_symbols=named_symbols, spare=spare)
        return blocks, stream, log

    def prepare_blocks(self, counts, rows, edges, *, named_symbols=False, spare=0):
        jump_tables = self.reserve(0x40)
        put_address_tree(self, jump_tables, ())
        self.put(self.function + 0x3A8, "Q", jump_tables)
        self.labels = tuple(self.reserve(0x30) + 8 for _ in rows)
        if named_symbols:
            for index, label in enumerate(self.labels):
                name = f"bb{index}".encode("ascii")
                record = self.reserve(0x30)
                self.put(record, "Q", len(name))
                self.machine.mem_write(record + 0x18, name)
                self.put(label - 8, "Q", record)
                self.put(label + 8, "B", 1)
        blocks = self.setup_function(self.function, self.labels, 35_000, 1.0)
        symbol_operands = tuple(self.expression_for(label) for label in self.labels)
        for block, block_rows, count in zip(blocks, rows, counts, strict=True):
            body = tuple(row._replace(operands=tuple((kind, symbol_operands[value] if kind == SYMBOL else value)
                                                    for kind, value in row.operands)) for row in block_rows)
            self.put(block + 0x98, "Q", count)
            self.write_block_code(block, body, spare)
        for block, outgoing in zip(blocks, edges, strict=True):
            for destination, count, miss in outgoing:
                self.add_edge(block, blocks[destination], count, miss)
        return blocks

    def prepare_loop_fixture(self, fixture, named_symbols):
        blocks, stream, log = self.prepare_graph(fixture.counts, fixture.rows, fixture.edges, named_symbols=named_symbols)
        main_loop = self.prepare_loop_maps(fixture, blocks)
        return blocks, main_loop, stream, log

    def prepare_loop_maps(self, fixture, blocks):
        self.put(blocks[4] + 0xB0, "B", fixture.anchor)
        self.loop_info, self.tree = (self.reserve(n) for n in (0x40, 0x80))
        self.put(self.function + 0xA8, "2Q", self.loop_info, self.tree)
        main_loop = VectorPairProbe.make_loop(self, blocks[1:6], tuple(
            VectorPairProbe.make_loop(self, (blocks[index],), ()) for index in (fixture.scalar, 4)))
        MispredictRegionProbe.seed_map(self, self.loop_info, tuple((block, main_loop) for block in blocks[1:6]), 16)
        nodes = tuple(self.reserve(0x50) for _ in blocks)
        parents = (None, 0, 1, 1, fixture.vector_entry, 1, 5)
        for index, (parent, depth) in enumerate(zip(parents, (0, 1, 2, 2, 3, 2, 3), strict=True)):
            self.put(nodes[index], "2QI", blocks[index], nodes[parent] if parent is not None else 0, depth)
        MispredictRegionProbe.seed_map(self, self.tree + 0x18, tuple(zip(blocks, nodes, strict=True)), 16)
        self.initialize_options()
        return main_loop

    def initialize_options(self):
        for name, (rva, _, _, default) in OPTIONS.items():
            self.put(rva, "B" if name.endswith("-alo") else "I", default)
        self.put(PRINT_ABSTRACT, "B", 0)

    def replay(self, fixture, named_symbols):
        blocks, main_loop, stream, log = self.prepare_loop_fixture(fixture, named_symbols)
        self.put(self.stack_pointer, "Q", RETURN)
        for register, value in ((UC_X86_REG_RSP, self.stack_pointer), (UC_X86_REG_RCX, self.state),
                                (UC_X86_REG_RDX, self.function)):
            self.machine.reg_write(register, value)
        self.machine.emu_start(COLLECT, RETURN, count=450_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) in (RETURN, self.stop_site) and not self.locked
        for offset, expected in ((0x18, (main_loop,)), (0x30, (blocks[1],))):
            begin, end = self.get(self.state + offset, "2Q")
            actual = self.get(begin, f"{(end - begin) // 8}Q") if end != begin else ()
            assert actual == (expected if not fixture.counts[4] else ())
        self.retired = tuple(map(self.block_id, self.pointer_vector(self.function + 0x3F0)))
        self.log = bytes(self.machine.mem_read(log, self.get(stream + 0x20, "Q")[0] - log))
        return self.snapshot()


def check_graph(snapshot, counts, bodies, edges, encoder, decoder, opcodes):
    labels, graph = snapshot
    layout, decoded, bytes_by_block = encode_graph(graph, encoder, decoder, opcodes)
    for index, (label, (count, rows, successors, predecessors)) in enumerate(zip(labels, graph, strict=True)):
        assert count == counts[label]
        assert tuple((labels[target], ec, mc) for target, ec, mc in successors) == edges[label]
        assert sorted(labels[source] for source in predecessors) == [
            source for source in labels if any(target == label for target, _, _ in edges[source])
        ]
        assert tuple(row for row in rows if not row.opcode.startswith(("JCC", "JMP"))) == bodies[label]
        fallthrough = labels[index + 1] if index + 1 < len(labels) else None
        jumps = [ins for ins in decoded[index] if ins.group(CS_GRP_JUMP)]
        targets = tuple(layout[target] for target, _, _ in successors)
        if len(targets) == 2:
            assert len(jumps) in (1, 2)
            assert jumps[0].mnemonic == "jne" and jumps[0].operands[0].imm == targets[0]
            if len(jumps) == 2:
                assert jumps[1].mnemonic == "jmp" and jumps[1].operands[0].imm == targets[1]
            else:
                assert fallthrough is not None and layout[index + 1] == targets[1]
        elif targets:
            if jumps:
                assert len(jumps) == 1 and jumps[0].mnemonic == "jmp" and jumps[0].operands[0].imm == targets[0]
            else:
                assert labels[successors[0][0]] == fallthrough
        else:
            assert not jumps and rows[-1].opcode == "RET64"
    return sum(row.opcode.startswith(("JCC", "JMP")) for _, rows, _, _ in graph for row in rows), bytes_by_block


def compare(image):
    probe, encoder = DevectorPruningProbe(image), EmissionProbe(image)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    profiles = {
        "cold_edge": (30_000, 0, 0, 35_000),
        "unknown_hot_edge": (30_000, 0, 0, UNKNOWN_COUNT),
        "counted_edge_to_zero_count_block": (30_000, 0, 35_000, 0),
        "both_edges_counted": (30_000, 0, 1, 35_000),
        "neither_edge_counted": (30_000, 0, 0, 0),
        "sampled_destination": (30_000, 1, 0, 35_000),
        "unknown_destination": (30_000, UNKNOWN_COUNT, 0, 35_000),
        "below_threshold": (9_999, 0, 0, 35_000),
        "at_threshold": (10_000, 0, 0, 35_000),
        "unknown_dominator": (UNKNOWN_COUNT, 0, 0, 35_000),
    }
    totals, witnesses = Counter(), []
    for (name, profile), cold_taken, move, anchor, vector_count in product(
        profiles.items(), (False, True), (False, True), (False, True), (0, 1),
    ):
        case = (name, cold_taken, move, anchor, vector_count)
        fixture = function_fixture(probe, profile, cold_taken, move, anchor, vector_count)
        outcome = probe.replay(fixture, cold_taken)
        counts, edges = list(fixture.counts), list(fixture.edges)
        bodies = [tuple(row for row in body if not row.opcode.startswith(("JCC", "JMP"))) for body in fixture.rows]
        initial_edges = edges[1]
        edge_counts = tuple(ec for _, ec, _ in initial_edges)
        admitted = not vector_count and one_sided_branch_index(counts[1], (True,), edge_counts) is not None
        if admitted and move:
            zero = bodies[1][0]
            bodies[1] = bodies[1][1:]
            cold = edge_counts.index(0)
            hot, _, _ = initial_edges[1 - cold]
            target, _, _ = initial_edges[cold]
            bodies[hot] = (zero, *bodies[hot])
            bodies.append((zero,))
            counts.append(0)
            edges[1] = tuple((7, 0, 0) if i == cold else edge for i, edge in enumerate(initial_edges))
            edges.append(((target, 0, 0),))
            assert probe.moved == [zero.location], case
        else:
            assert not probe.moved, case
        assert (probe.after_motion is None) == bool(vector_count), case
        if probe.after_motion:
            assert probe.after_motion[0] == tuple(range(len(counts))), case
            check_graph(probe.after_motion, counts, bodies, edges, encoder, decoder, probe.opcodes)
        cut = None if vector_count else dominator_cold_edge_index(
            counts[1], (True,), tuple(ec for _, ec, _ in edges[1]), tuple(counts[target] for target, _, _ in edges[1]))
        live = set(range(len(counts)))
        retired_bytes = 0
        if cut is not None:
            target, cut_count, _ = edges[1][cut]
            edges[1] = (edges[1][1 - cut],)
            assert probe.cuts == [(1, target)], case
            expected_name = f"bb{target}".encode("ascii") if cold_taken and target != 7 else b""
            assert probe.log == b"IBOT-INFO: DeVector removed edge from " + (b"bb1" if cold_taken else b"") + b" to " + expected_name + b"\n"
            pending = [0, 4] if anchor else [0]
            live.clear()
            while pending:
                label = pending.pop()
                if label not in live:
                    live.add(label)
                    pending.extend(dest for dest, _, _ in edges[label])
            assert probe.marked == tuple(sorted(live)), case
            _, encodings = check_graph(probe.before_pruning, counts, bodies, edges, encoder, decoder, probe.opcodes)
            retired_bytes = sum(len(data) for label, data in zip(probe.before_pruning[0], encodings, strict=True)
                                if label not in live)
            totals.update(cuts=1, cut_nonzero_count_edges=bool(cut_count), cuts_with_anchored_vector=anchor)
        else:
            assert not probe.cuts and probe.before_pruning is None and probe.log == b"", case
        retired = tuple(i for i in range(len(counts)) if i not in live)
        assert outcome[0] == tuple(sorted(live)) and probe.retired == retired, case
        if cut is not None:
            assert probe.get(probe.prune_result, "I4xQ") == (len(retired), retired_bytes), case
        assert probe.get(probe.state + 0x10, "I") == (7 + int(cut is not None),), case
        fixups, _ = check_graph(outcome, counts, bodies, edges, encoder, decoder, probe.opcodes)
        totals.update(functions=1, selected_pairs=not vector_count, zero_definitions_moved=len(probe.moved),
                      retired_blocks=len(retired), retired_code_bytes=retired_bytes, final_branch_fixups=fixups)
        if not vector_count and name in ("cold_edge", "counted_edge_to_zero_count_block", "sampled_destination"):
            witnesses.append(dict(profile=name, cold_taken=cold_taken, moved=bool(probe.moved), anchored=anchor,
                                  cuts=probe.cuts, retired=retired, remaining=outcome[0], log=probe.log.decode("ascii")))
    return dict(totals=dict(totals), witnesses=witnesses)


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
