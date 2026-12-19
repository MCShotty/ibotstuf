"""Run de-vectorization with Intel-built loop and dominator analyses."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RSP

from ibot.reference.control_flow import Block, Edge, EdgeKind, Graph
from ibot.reference.loop_analysis import analyze_natural_loops
from .audit_intel_devector_function import DevectorFunctionProbe, function_with_spills
from .audit_intel_devector_spills import available_masks
from .audit_intel_icp_index_vector import TEMP_LABEL
from .audit_intel_inline_clone_worker import ALIGNED_ALLOCATE
from .audit_intel_inline_multiblock import MAKE_LABEL
from .audit_intel_inline_traversal import ALLOCATION_FREE
from .audit_intel_loop_analysis import CODE, DATA, LoopAnalysisProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import map_ranges


RANGES = {
    "discover_loops_before_selection": (0x3912E9, 0x3912EE),
    "rediscover_loops_after_cfg_cleanup": (0x39193C, 0x391944),
}
PROFILES = {
    "unobserved_vector_path": ((30_000, 0, 0, 35_000), 0),
    "both_paths_sampled": ((30_000, 0, 1, 35_000), 0),
    "vector_executed": ((30_000, 0, 0, 35_000), 1),
    "below_branch_gate": ((9_999, 0, 0, 35_000), 0),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address in (0x3912E9, 0x39193F):
        assert (instructions[address].mnemonic, instructions[address].op_str) == ("call", "0x299ae0")
    return dict(ranges=ranges, original_loop_analysis="loop-analysis.json", original_function_replay="devector-function.json",
                mapped_code_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                    for start, end in CODE},
                fixtures=["decoded instruction CFG and raw profiles", "supplied instruction live-in masks",
                          "deferred abstract-analysis constructors, memory and assembler services"])


class DevectorNativeLoopProbe(DevectorFunctionProbe):
    read_map = LoopAnalysisProbe.read_map
    read_analysis = LoopAnalysisProbe.read_analysis
    fill = LoopAnalysisProbe.fill
    max_allocation_size = 0x5000

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, CODE, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        for address in (ALIGNED_ALLOCATE, ALLOCATION_FREE, TEMP_LABEL, MAKE_LABEL):
            self.machine.mem_write(address, b"\xc3")

    def prepare_loop_fixture(self, fixture, named_symbols):
        blocks, stream, log = self.prepare_graph(fixture.counts, fixture.rows, fixture.edges, named_symbols=named_symbols)
        self.initialize_options()
        self.put(blocks[4] + 0xB0, "B", fixture.anchor)
        self.analysis_before = self.analysis_after = None
        return blocks, None, stream, log

    def provide_loops(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.function
        caller, = self.get(uc.reg_read(UC_X86_REG_RSP), "Q")
        self.analysis_calls.append(caller)
        if caller == 0x391944:
            assert self.pass_vector(0x18) == ()
            self.before_reselection = self.snapshot()
            self.prepare_liveness(uc.reg_read(UC_X86_REG_RBP))
        else:
            assert caller == 0x3912EE and self.get(self.function + 0xA8, "2Q") == (0, 0)

    def note_collection(self, uc, address, size, data):
        super().note_collection(uc, address, size, data)
        self.analysis_before, self.initial_info, self.dominators = self.read_analysis()
        if self.initial_loops:
            assert len(self.initial_loops) == 1 and self.initial_dominators == (self.blocks[1],)

    def note_reselection(self, uc, address, size, data):
        super().note_reselection(uc, address, size, data)
        self.analysis_after, info, tree = self.read_analysis()
        assert tree == self.dominators and info != self.initial_info and self.initial_info not in self.allocations


def comparison_graph(labels, counts, edges):
    blocks = tuple(Block(label, successors=tuple(Edge(target, EdgeKind.JUMP, count, miss) for target, count, miss in outgoing))
                   for label, outgoing in zip(labels, edges, strict=True))
    return Graph(0, blocks), dict(zip(labels, counts, strict=True)), 35_000, 1.0


def compare(image):
    probe, control = DevectorNativeLoopProbe(image), DevectorFunctionProbe(image)
    totals, witnesses = Counter(), []
    for (name, (profile, vector_count)), cold_taken, move, hoist, scratch, width in product(
        PROFILES.items(), (False, True), (False, True), (False, True), ("both_free", "all_live"), (32, 64),
    ):
        case = (name, cold_taken, move, hoist, scratch, width)
        fixture = function_with_spills(probe, profile, vector_count, cold_taken, move, width)
        masks = available_masks(probe, tuple(row for block in fixture.rows for row in block), width, scratch)
        expected = control.run_function(fixture, masks, True, hoist, cold_taken)
        actual = probe.run_function(fixture, masks, True, hoist, cold_taken)
        assert actual == expected, (case, actual, expected, probe.analysis_before, probe.analysis_after)
        assert (probe.cuts, probe.retired, probe.log) == (control.cuts, control.retired, control.log)
        assert (probe.candidates, probe.queries, probe.refreshes) == (control.candidates, control.queries, control.refreshes)
        assert probe.get(probe.state + 0x10, "I") == control.get(control.state + 0x10, "I")
        initial = analyze_natural_loops(*comparison_graph(tuple(range(len(fixture.rows))), fixture.counts, fixture.edges))
        assert probe.analysis_before == initial, case
        if probe.cuts:
            labels, graph = probe.before_reselection
            counts = tuple(count for count, _, _, _ in graph)
            edges = tuple(tuple((labels[target], count, miss) for target, count, miss in outgoing)
                          for _, _, outgoing, _ in graph)
            fresh = analyze_natural_loops(*comparison_graph(labels, counts, edges))
            assert (probe.analysis_after.roots, probe.analysis_after.membership) == (fresh.roots, fresh.membership), case
            assert probe.analysis_after.dominators == probe.analysis_before.dominators
            assert len(probe.reselected_loops) == 1
        else:
            assert probe.analysis_after is None and probe.reselected_loops is None
        totals.update(functions=1, initial_loop_discoveries=1, initial_selections=bool(probe.initial_loops),
                      rediscoveries=len(probe.analysis_calls) - 1, retained_blocks=len(actual[0]),
                      retired_blocks=len(probe.retired), spill_rewrites=sum(bool(candidates) for candidates in probe.candidates),
                      hoist_admissions=probe.insertion is not None)
        if name == "unobserved_vector_path" and not move and cold_taken and width == 64 and scratch == "both_free":
            witnesses.append(dict(hoist=hoist, initial_membership=probe.analysis_before.membership,
                                  refreshed_membership=probe.analysis_after.membership,
                                  retired=probe.retired, diagnostics=probe.log.decode("ascii")))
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
