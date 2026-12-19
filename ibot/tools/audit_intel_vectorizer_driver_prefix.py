"""Run the original forward vectorizer through admission and loop discovery."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP, UC_X86_REG_R14,
)

from ibot.reference.control_flow import Block, Edge, EdgeKind, Graph
from ibot.reference.loop_analysis import analyze_natural_loops
from ibot.reference.vectorization import CandidateInstruction, select_loop_candidates
from .audit_intel_icp_index_vector import TEMP_LABEL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_inline_clone_worker import ALIGNED_ALLOCATE
from .audit_intel_inline_traversal import ALLOCATION_FREE
from .audit_intel_loop_analysis import CODE as LOOP_CODE, DATA as LOOP_DATA, LoopAnalysisProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_callee import DEFAULT_VALUES, expected_callee
from .audit_intel_vectorizer_candidates import Call, programs
from .audit_intel_vectorizer_native_admission import callee_fixture
from .audit_intel_vectorizer_native_groups import VectorizerNativeGroupsProbe, successors_from_predecessors
from .audit_intel_x86_shortening import map_ranges


START, AFTER_LOOPS, DONE = 0x347085, 0x347380, 0x347E62
MEMSET = 0x172CE00
RANGES = {
    "scan_functions_and_publish_accepted_constants": (START, AFTER_LOOPS),
    "advance_source_address_tree": (0x347DF6, DONE),
}
ORIGINAL_CONTEXT_ADDRESSES = (0x90011, 0x70210)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x347085, "mov", "rsi, qword ptr [r14 + 0xb0]"),
        (0x3470B4, "cmp", "byte ptr [r12 + 0xf9], 0"),
        (0x3470F8, "call", "0x33f8d0"), (0x347127, "mov", "rax, qword ptr [r14 + 8]"),
        (0x347175, "mov", "qword ptr [rdi], rax"), (0x347366, "call", "0x292330"),
        (0x34728C, "mov", "qword ptr [rbx], r12"), (0x34737B, "call", "0x299ae0"),
        (0x347E58, "je", "0x3470b0"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, native_admission="vectorizer-native-groups.json", native_loop_analysis="loop-analysis.json",
                fixtures=["function address tree and decoded CFGs with profiles", "initialized pass frame and context address vector",
                          "runtime allocation, copy, fill, and lock services"])


class VectorizerDriverProbe(VectorizerNativeGroupsProbe):
    heap_size = 0x40000
    max_allocation_size = 0x8000
    read_map = LoopAnalysisProbe.read_map
    read_analysis = LoopAnalysisProbe.read_analysis
    fill = LoopAnalysisProbe.fill

    def __init__(self, image):
        super().__init__(image)
        code = (*RANGES.values(), *LOOP_CODE, (0x292330, 0x2923CA), (0x34CD10, 0x34CD70),
                (0x9F220, 0x9F281), (MEMSET, MEMSET + 1))
        map_ranges(self.machine, image, code, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, LOOP_DATA, UC_PROT_READ, reuse_pages=True)
        for address in (ALIGNED_ALLOCATE, ALLOCATION_FREE, TEMP_LABEL, MEMSET):
            self.machine.mem_write(address, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.fill, begin=MEMSET, end=MEMSET)
        for address, callback in ((0x3470B0, self.visit), (0x3470F8, self.begin_admission),
                                  (AFTER_LOOPS, self.stop_driver), (DONE, self.stop_driver)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def visit(self, uc, address, size, data):
        node = uc.reg_read(UC_X86_REG_RSI)
        self.visits.append(self.get(node + 0x20, "Q")[0])

    def begin_admission(self, uc, address, size, data):
        function = uc.reg_read(UC_X86_REG_RDX)
        assert self.get(function + 0xF9, "B") == (0,) and self.constant_addresses() == ()
        self.admission_visits.append(self.get(function - 8, "Q")[0])

    def stop_driver(self, uc, address, size, data):
        self.completed_at = address
        uc.emu_stop()

    def write_function_tree(self, schedule):
        old = self.functions[0]
        header = self.reserve(0x530 * (len(schedule) + 1))
        tree = put_address_tree(self, header, ((source, 0) for source, _ in schedule), stride=0x530)
        self.put(self.context + 0xB0, "2Q", header, len(schedule))
        for source, mode in schedule:
            function = tree[source]
            if mode == "primary":
                self.machine.mem_write(function, bytes(self.machine.mem_read(old, 0x500)))
                self.caller_functions.remove(old)
                self.caller_functions.add(function)
                self.owned_blocks[function] = self.owned_blocks.pop(old)
                self.functions = (function, *self.functions[1:])
                for block in self.blocks:
                    self.put(block + 0x68, "Q", function)
                bucket, = self.get(self.context + 0x300, "Q")
                symbol_node, = self.get(bucket + 8, "Q")
                assert self.get(symbol_node + 0x18, "Q") == (old,)
                self.put(symbol_node + 0x18, "Q", function)
            else:
                self.owned_blocks[function] = ()
                self.caller_functions.add(function)
                self.functions = (*self.functions, function)
                self.put(function + 0xA0, "Q", self.context)
                self.put(function + 0xF9, "B", mode == "skip")
        return self.functions[0]

    def read_vector(self, header):
        begin, end, capacity = self.get(header, "3Q")
        assert begin <= end <= capacity and (end - begin) % 8 == 0
        return self.get(begin, f"{(end - begin) // 8}Q") if begin else ()

    def enter_driver_frame(self, stack, frame):
        self.machine.mem_write(stack, bytes(0x550))
        self.put(stack + 0x38, "Q", self.state)
        self.put(frame + 0x28, "Q", self.reserve(8))
        for reg, value in ((UC_X86_REG_RSP, stack), (UC_X86_REG_RBP, frame),
                           (UC_X86_REG_RBX, self.state), (UC_X86_REG_R14, self.context)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(START, DONE + 1, count=700_000)

    def replay_driver(self, bodies, predecessors, order, schedule, capacity):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.histograms, self.callee_checks, self.verdicts = [], [], []
        self.region_groups, self.abstract_calls, self.locked = {}, [], False
        self.visits, self.admission_visits = [], []
        self.completed_at = None
        self.prepare_bodies(bodies, predecessors, order, 40_000)
        symbols = self.prepare_memory_metadata()
        callee, _ = callee_fixture(16)
        self.write_callee(self.functions[1], callee, (), symbols)
        self.write_callee(self.functions[2], callee, (), symbols)
        self.function = self.write_function_tree(schedule)
        self.machine.mem_write(self.function + 0x410, bytes(self.machine.mem_read(self.function + 0x3E0, 16)))
        counts, edge_rows = (80_000, 70_000), []
        for i, (block, targets) in enumerate(zip(self.blocks, successors_from_predecessors(predecessors), strict=True)):
            self.put(block + 0x98, "Q", counts[i])
            values = tuple((target, 50_000 if i == target else 100, 6 + j) for j, target in enumerate(targets))
            edge_rows.append(values)
            storage = self.reserve(max(16, 16 * len(values)))
            self.put(block + 0x38, "QII", storage, len(values), len(values))
            for j, (_, count, misses) in enumerate(values):
                self.put(storage + 16 * j, "2Q", count, misses)
        self.seed_constants(16)
        vector = self.reserve(capacity * 8) if capacity else 0
        used = min(capacity, len(ORIGINAL_CONTEXT_ADDRESSES))
        if vector:
            self.put(vector, f"{used}Q", *ORIGINAL_CONTEXT_ADDRESSES[:used])
        self.put(self.context + 8, "3Q", vector, vector + 8 * used, vector + 8 * capacity)
        stack = self.stack_pointer - 0x538
        frame = stack + 0x100
        self.enter_driver_frame(stack, frame)
        assert self.completed_at == self.machine.reg_read(UC_X86_REG_RIP) and not self.locked
        loop_analysis = self.read_analysis()[0] if self.completed_at == AFTER_LOOPS else None
        pointers = self.read_vector(frame - 0x70) if loop_analysis else ()
        admitted = tuple(self.blocks.index(pointer) for pointer in pointers)
        accepted_functions = tuple(self.get(fn - 8, "Q")[0] for fn in self.read_vector(frame - 0x58))
        if loop_analysis:
            graph = Graph(order[0], tuple(Block(i, successors=tuple(Edge(target, EdgeKind.JUMP, count, misses)
                                                                    for target, count, misses in edge_rows[i])) for i in order))
            assert loop_analysis == analyze_natural_loops(graph, dict(enumerate(counts)), 40_000, 1.0)
        return admitted, accepted_functions, self.read_vector(self.context + 8)


def compare(probe):
    selected_programs = {"exact", "split_groups", "missing_group", "two_callees", "retained_then_empty"}
    rows = tuple((name, blocks) for name, blocks in programs() if name in selected_programs)
    schedules = (
        (), ((600, "skip"),), ((400, "empty"),), ((500, "primary"),),
        ((700, "empty"), (500, "primary"), (400, "skip"), (100, "empty")),
        ((600, "primary"), (200, "skip"), (300, "skip"), (900, "skip")),
    )
    callees = expected_callee(*callee_fixture(16), capacity=0)[1]
    predecessors = ((1, 0), (0, 1))
    totals, witnesses = Counter(), []
    for (name, bodies), schedule, order, capacity in product(rows, schedules, ((0, 1), (1, 0)), (0, 1, 4, 16, 32)):
        source = next((source for source, mode in schedule if mode == "primary"), None)
        normalized = tuple(tuple(row.as_instruction() if isinstance(row, Call) else CandidateInstruction(row)
                                 for row in body) for body in bodies)
        selection = select_loop_candidates(normalized, predecessors, order, {1, 2}, {1, 2})
        admitted = () if source is None else selection.blocks
        expected_visits = tuple((address, mode) for address, mode in sorted(schedule)
                                if not admitted or address <= source)
        actual = probe.replay_driver(bodies, predecessors, order, schedule, capacity)
        assert actual == (admitted, (source,) if admitted else (),
                          callees if admitted else ORIGINAL_CONTEXT_ADDRESSES[:capacity]), (name, schedule, order, capacity, actual)
        assert probe.visits == [address for address, _ in expected_visits]
        assert probe.admission_visits == [address for address, mode in expected_visits if mode != "skip"]
        assert len(probe.admission_visits) + len(probe.verdicts) == len(probe.groups_seen)
        if not probe.admission_visits:
            assert probe.constant_addresses() == DEFAULT_VALUES
        totals.update(cases=1, visited_functions=len(probe.visits), admitted_functions=bool(admitted),
                      skip_flags=len(probe.visits) - len(probe.admission_visits),
                      accepted_blocks=len(admitted), native_loop_builds=bool(admitted),
                      address_words_written=len(callees) * bool(admitted))
        if name == "split_groups" and capacity == 4 and len(schedule) == 4:
            witnesses.append(dict(visited=probe.visits, scanned=probe.admission_visits,
                                  admitted=admitted, address_words=len(actual[-1])))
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerDriverProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
