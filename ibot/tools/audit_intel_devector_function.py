"""Replay the original per-function de-vectorization worker through its return."""

import argparse
from collections import Counter
from dataclasses import replace
import hashlib
from itertools import product
import json
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from .audit_intel_devector_candidates import AFTER_COLLECT, COLLECT
from .audit_intel_devector_cleanup import BEFORE_REANALYSIS, DevectorCleanupProbe
from .audit_intel_devector_hoist import OPTION, DevectorHoistProbe, expected_hoist
from .audit_intel_devector_pruning import DevectorPruningProbe, function_fixture
from .audit_intel_devector_spills import REFINE_LIVENESS, SOLVE_LIVENESS, available_masks, fixture_rows, model_spills
from .audit_intel_icp_live_state import STATE_TAG
from .audit_intel_icp_live_transfer import WORD_COUNT, words
from .audit_intel_mispredict_region_entry import MispredictRegionProbe
from .audit_intel_ntstore_loop import encode_graph
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vector_pairs import REGISTER_INFO
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import RETURN, map_ranges


AFTER_RESELECTION, RELEASE_ANALYSIS = 0x391CC7, 0x6400000
RANGES = {
    "refresh_loop_and_register_analyses_then_scan_owned_blocks": (BEFORE_REANALYSIS, 0x391AD8),
    "append_reselected_loop": (0x391C9D, 0x391CC3),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x391937, "mov", "qword ptr [r12 + 0x20], rax"), (0x39193F, "call", "0x299ae0"),
        (0x391948, "call", "0x823440"), (0x391950, "call", "0x35dab0"),
        (0x391959, "call", "0x823440"), (0x391961, "call", "0x369ae0"),
        (0x39198B, "cmp", "rax, 0x20"), (0x391A07, "cmp", "qword ptr [r8 + 8], 0"),
        (0x391A8D, "call", "0x3b8340"), (0x391AAA, "call", "0x3b8340"),
        (0x391AB4, "je", "0x391cb6"), (0x391CB1, "call", "0x280930"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, function_entry=COLLECT, counted_change_offset=0x10,
                fixtures=["source CFG and original profile words", "initial loop membership and dominator maps",
                          "refreshed loop membership after CFG cleanup", "cached instruction liveness and refresh callbacks",
                          "deferred abstract analyses and runtime memory services"])


class DevectorFunctionProbe(DevectorHoistProbe, DevectorCleanupProbe):
    stop_site = RETURN
    emulation_budget = 700_000

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(RELEASE_ANALYSIS, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.machine.mem_write(RELEASE_ANALYSIS, b"\xc3")
        for site, callback in (
            (AFTER_COLLECT, self.note_collection), (AFTER_RESELECTION, self.note_reselection),
            (RELEASE_ANALYSIS, self.release_analysis),
        ):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def pass_vector(self, offset):
        begin, end = self.get(self.state + offset, "2Q")
        return self.get(begin, f"{(end - begin) // 8}Q") if end != begin else ()

    def note_collection(self, uc, address, size, data):
        self.initial_loops = self.pass_vector(0x18)
        self.initial_dominators = self.pass_vector(0x30)

    def note_reselection(self, uc, address, size, data):
        self.reselected_loops = self.pass_vector(0x18)

    def provide_loops(self, uc, address, size, data):
        super().provide_loops(uc, address, size, data)
        caller, = self.get(uc.reg_read(UC_X86_REG_RSP), "Q")
        self.analysis_calls.append(caller)
        if caller == 0x3912EE:
            return
        assert caller == 0x391944 and self.pass_vector(0x18) == ()
        self.before_reselection = self.snapshot()
        members = tuple(self.blocks[label] for label in (1, self.fixture.scalar, 5))
        assert all(block in self.pointer_vector(self.function + 0x3E0) for block in members)
        self.refreshed_loop = self.make_member_loop(members)
        MispredictRegionProbe.seed_map(self, self.loop_info, tuple(
            (block, self.refreshed_loop) for block in members if self.use_head_membership or block != members[0]), 16)
        self.prepare_liveness(uc.reg_read(UC_X86_REG_RBP))

    def prepare_liveness(self, frame):
        self.analysis, methods = self.reserve(0x90), self.reserve(8)
        self.put(frame + 0x80, "Q", self.analysis)
        self.put(methods, "Q", RELEASE_ANALYSIS)
        self.put(self.analysis, "QIB", methods, STATE_TAG, 1)
        self.put(self.analysis + 0x10, "2Q", self.context, self.function)

    def release_analysis(self, uc, address, size, data):
        assert (uc.reg_read(UC_X86_REG_RCX), uc.reg_read(UC_X86_REG_RDX)) == (self.analysis, 1)
        assert self.allocations.pop(self.analysis) == 0x90
        self.released += 1

    def run_function(self, fixture, live_masks, head_is_member, hoist, named_symbols):
        self.fixture, self.use_head_membership = fixture, head_is_member
        self.analysis_calls, self.refreshes, self.queries, self.candidates = [], [], [], []
        self.merges, self.retirement_stats, self.plans, self.removals = [], [], [], []
        self.released, self.outside, self.insertion = 0, (), None
        self.before_reselection = self.refreshed_loop = self.reselected_loops = None
        self.blocks, self.initial_loop, stream, log = self.prepare_loop_fixture(fixture, named_symbols)
        self.masks = {}
        for location, registers in live_masks.items():
            state, data = self.reserve(0x48), self.reserve(8 * WORD_COUNT)
            self.put(data, f"{WORD_COUNT}Q", *words(registers))
            self.put(state, "QII", data, WORD_COUNT, WORD_COUNT)
            self.put(state + 0x40, "I", len(self.widths))
            self.masks[location] = state
        self.put(self.context + 0x3F0, "Q", REGISTER_INFO)
        self.put(OPTION, "B", hoist)
        self.call(COLLECT, ((UC_X86_REG_RCX, self.state), (UC_X86_REG_RDX, self.function)), count=self.emulation_budget)
        assert not self.locked
        self.log = bytes(self.machine.mem_read(log, self.get(stream + 0x20, "Q")[0] - log))
        self.retired = tuple(map(self.block_id, self.pointer_vector(self.function + 0x3F0)))
        return self.snapshot()


def function_with_spills(probe, profile, vector_count, cold_taken, move, width):
    fixture = function_fixture(probe, profile, cold_taken, move, False, vector_count)
    spill = fixture_rows(probe, width)["matching"]
    rows = list(fixture.rows)
    rows[fixture.scalar] = (*tuple(row._replace(location=0x4220 + i) for i, row in enumerate(spill)), *rows[fixture.scalar])
    rows[5] = (*tuple(row._replace(location=0x4520 + i) for i, row in enumerate(spill[:2])), *rows[5])
    return replace(fixture, rows=tuple(rows))


def compare(image):
    probe, prefix, encoder = DevectorFunctionProbe(image), DevectorPruningProbe(image), EmissionProbe(image)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    profiles = {
        "one_sided": ((30_000, 0, 0, 35_000), 0),
        "balanced": ((30_000, 0, 1, 35_000), 0),
        "no_pair": ((30_000, 0, 0, 35_000), 1),
    }
    totals, witnesses = Counter(), []
    for (name, (profile, vector_count)), cold_taken, move, head_member, hoist, live_style, width in product(
        profiles.items(), (False, True), (False, True), (False, True), (False, True), ("both_free", "all_live"), (32, 64),
    ):
        case = (name, cold_taken, move, head_member, hoist, live_style, width)
        fixture = function_with_spills(probe, profile, vector_count, cold_taken, move, width)
        live_masks = available_masks(probe, tuple(row for rows in fixture.rows for row in rows), width, live_style)
        expected_labels, prefix_graph = prefix.replay(fixture, cold_taken)
        cut = name == "one_sided"
        assert bool(prefix.cuts) == cut and bool(vector_count) != bool(prefix.after_motion), case
        actual_labels, actual_graph = probe.run_function(fixture, live_masks, head_member, hoist, cold_taken)
        assert actual_labels == expected_labels and probe.cuts == prefix.cuts and probe.retired == prefix.retired
        assert not probe.merges and not probe.removals
        assert probe.initial_loops == (() if vector_count else (probe.initial_loop,))
        assert probe.initial_dominators == (() if vector_count else (probe.blocks[1],))
        assert probe.analysis_calls == ([0x3912EE, 0x391944] if cut else [0x3912EE])
        assert probe.released == int(cut)
        assert (probe.before_reselection is not None) == cut
        if cut:
            assert probe.before_reselection == (expected_labels, prefix_graph)
            assert probe.reselected_loops == ((probe.refreshed_loop,) if head_member else ())
        else:
            assert probe.reselected_loops is None
        rows = tuple(row for _, row, _, _ in prefix_graph)
        counts = tuple(count for count, _, _, _ in prefix_graph)
        edges = tuple(outgoing for _, _, outgoing, _ in prefix_graph)
        queries, choices, spill_index = (), (), None
        moved = 0
        log = prefix.log
        if cut and head_member:
            scalar = expected_labels.index(fixture.scalar)
            modified, queries, choices, spill_index = model_spills(probe, rows[scalar], counts[scalar], live_masks)
            rows = (*rows[:scalar], modified, *rows[scalar + 1:])
            if spill_index is not None:
                label = f"bb{fixture.scalar}" if cold_taken else ""
                log += f"IBOT-INFO: DeVector removed spill in {label}'s {spill_index}th inst \n".encode("ascii")
            loops = (tuple(expected_labels.index(label) for label in (1, fixture.scalar, 5)),)
            rows, candidates, index, moved = expected_hoist(rows, edges, counts, loops, hoist)
            assert probe.outside == tuple(expected_labels[i] for i in candidates) and probe.insertion == index
        else:
            assert not probe.outside and probe.insertion is None
        expected_graph = tuple((count, rows[i], outgoing, incoming)
                               for i, (count, _, outgoing, incoming) in enumerate(prefix_graph))
        assert actual_graph == expected_graph, (case, actual_graph, expected_graph)
        assert tuple(probe.queries) == queries and tuple(probe.candidates) == choices
        assert probe.refreshes == [SOLVE_LIVENESS, REFINE_LIVENESS] * (int(cut) + int(spill_index is not None))
        assert probe.log == log, (case, probe.log, log)
        assert probe.get(probe.state + 0x10, "I") == (7 + int(cut),)
        _, _, encodings = encode_graph(actual_graph, encoder, decoder, probe.opcodes)
        totals.update(functions=1, selected_initial=bool(probe.initial_loops), changed_functions=cut,
                      new_loop_lists=cut, reselected_loops=bool(probe.reselected_loops),
                      retired_blocks=len(probe.retired), spills_removed=spill_index is not None,
                      hoisted_pairs=moved, checked_code_bytes=sum(map(len, encodings)))
        if cut and cold_taken and not move and width == 64 and head_member:
            witnesses.append(dict(live_style=live_style, hoist=hoist, retired=probe.retired,
                                  spill_index=spill_index, hoisted_pairs=moved, code=[data.hex() for data in encodings]))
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
