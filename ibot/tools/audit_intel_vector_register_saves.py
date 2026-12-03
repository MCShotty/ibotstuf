"""Verify region-based register reuse, save selection and complete output through both allocation passes."""

import argparse
from collections import Counter
from itertools import combinations
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_register_coloring import choose_vector_register
from ibot.reference.vector_register_interference import small_register_order
from ibot.reference.vector_register_saves import (
    covered_live_intervals, ordinary_region_registers, refine_region_conflicts, register_save_plan,
)
from .audit_intel_allocated_read_callers import ReadLoopBindings, SAVE_BUILDER, compare
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_compiled_sibling_loads import MODES, SOURCE
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_register_coloring import LIVE, RETURN_TO_LOWERING, tree_nodes, vector_bounds
from .audit_intel_vector_register_interference import InterferenceProbe, native_constraints
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder


REFINE, LOCALS, CAN_REUSE, REFINED = 0x84F990, 0x850106, 0x850136, 0x345262
ASSIGNED_INTEGERS, COVERAGE = 0x345445, 0x84F3E0
CLASSIFIED_INSTRUCTION = 0x84FB81


def ordinary_block_rows(probe, block, block_start=None):
    for index, node in enumerate(probe.read_vector(block + 0x10)):
        if probe.get(node + 0x60, "B")[0]:
            continue
        used, = probe.get(node + 0x160, "Q")
        slots = probe.operand_slots(node)
        assert used <= len(slots)
        values = [probe.get(slot, "Q")[0] for slot in slots[:used]]
        inputs = tuple(probe.get(v + 0x110, "I")[0] for v in values if probe.get(v, "B") == (0x1D,))
        position = probe.get(node + 0x1A8, "Q")[0] if block_start is None else block_start + 8 * index
        yield position, probe.get(node + 0x110, "I")[0], inputs


class RegionSaveProbe(ReadLoopBindings, InterferenceProbe):
    def __init__(self, image):
        super().__init__(image)
        self.observed_locals = False
        self.native_coverage = {}
        self.traced_positions = []
        for pc in (REFINE, CLASSIFIED_INSTRUCTION, LOCALS, CAN_REUSE, REFINED, RETURN_TO_LOWERING, ASSIGNED_INTEGERS, SAVE_BUILDER):
            self.machine.hook_add(UC_HOOK_CODE, self.refinement, begin=pc, end=pc)

    def refinement(self, machine, pc, size, data):
        r = machine.reg_read
        if pc == REFINE:
            self.preserve_set = r(reg.UC_X86_REG_RDX)
            self.regions, rows = self.region_inputs(r(reg.UC_X86_REG_R8))
            self.region_registers = ordinary_region_registers(rows, self.regions)
            self.positions = sorted(p for p, _, _ in rows if any(a <= p < b for a, b in self.regions))
        elif pc == CLASSIFIED_INSTRUCTION:
            assert r(reg.UC_X86_REG_AL) == 0
            self.traced_positions.append(self.get(r(reg.UC_X86_REG_RSI) + 0x1A8, "Q")[0])
        elif pc == LOCALS and not self.observed_locals:
            assert self.region_registers == set(tree_nodes(self, r(reg.UC_X86_REG_RBP) - 0x79))
            assert self.positions == sorted(self.traced_positions)
            self.observed_locals = True
        elif pc == CAN_REUSE:
            virtual, = self.get(r(reg.UC_X86_REG_RDI) + 0x20, "Q")
            self.native_coverage[virtual] = bool(r(reg.UC_X86_REG_AL))
        elif pc == REFINED:
            assert self.observed_locals
            roots = {self.roots[i] for group in self.static_classes for i in group}
            self.coverage = {v: covered_live_intervals(self.live[v], self.regions) for v in self.initial_graph}
            assert self.coverage == self.native_coverage
            self.refined_graph, self.preserved = refine_region_conflicts(self.live, self.regions, self.region_registers,
                                                                         self.initial_graph, roots)
            assert self.refined_graph == native_constraints(self, self.live_nodes)
            assert self.preserved == set(tree_nodes(self, self.preserve_set))
        elif pc == RETURN_TO_LOWERING:
            self.verify()  # Compare all native search visits, including the second pass.
            self.assigned, passes = {}, Counter()
            for raw, group in zip(self.static_classes, small_register_order(self.live, self.refined_graph), strict=True):
                candidates = tuple(self.roots[i] for i in raw)
                for v in group:
                    choice = choose_vector_register(candidates, self.refined_graph[v], self.assigned)
                    assert choice is not None and choice == self.choices[v]
                    self.assigned[v] = choice.physical
                    passes[choice.search_pass] += 1
            self.allocation_report = dict(roles={k: (v, self.names[self.assigned[v]]) for k, v in self.virtual_bindings.items()})
            self.passes = dict(sorted(passes.items()))
        elif pc == ASSIGNED_INTEGERS:
            self.exempt = self.assignment_exemptions()
            other_exempt = frozenset(tree_nodes(self, self.range_state + 0x88))
            aliases = {self.roots[r]: self.alias_at_width(r, 32) for r in self.static_classes[1]}
            self.saved = register_save_plan(self.preserved, self.assigned.values(), self.exempt | other_exempt, aliases)
        elif pc == SAVE_BUILDER:
            original = tuple(self.get(i, "Q")[0] for i in vector_bounds(self, r(reg.UC_X86_REG_R8), 8))
            assert self.saved == original, (self.saved, original)

    def region_inputs(self, vector):
        regions = tuple(self.get(i, "2Q") for i in vector_bounds(self, vector, 16))
        blocks, owners = tree_nodes(self, self.range_state + 0x68), set()
        for start, end in regions:
            owner, = (b for b in blocks if self.get(b + 0x138, "Q")[0] <= start and end <= self.get(b + 0x140, "Q")[0])
            owners.add(owner)
        return regions, [row for b in sorted(owners) for row in ordinary_block_rows(self, b)]

    def assignment_exemptions(self):
        return frozenset(tree_nodes(self, self.range_state + 0x78))

    def refinement_report(self):
        return dict(search_passes=self.passes, regions=self.regions, region_registers=sorted(self.region_registers),
                    selected_instructions=len(self.traced_positions),
                    removed_exclusions=sum(len(c.first_exclusions - c.second_exclusions) for c in self.refined_graph.values()),
                    region_preserves=[self.names[i] for i in sorted(self.preserved)],
                    exempt_assignments=[self.names[i] for i in sorted(self.exempt)])


def coverage_controls(vendor, work, decoder, cs, tool):
    _, image, rvas, sizes = link(work, source=SOURCE, modes=MODES)
    c, h = (decode_graph(tool, decoder, cs, image, rvas[n], sizes[n]) for n in ("count_reads", "twice"))
    p = RegionSaveProbe(vendor)
    initialize_terminal_trap(p, vendor)
    p.run_linked(c, h, rvas, "count_reads", until=RETURN_TO_LOWERING)
    choices = {part for k in range(len(p.regions) + 1) for part in combinations(p.regions, k)}
    choices.add(tuple(reversed(p.regions)))
    for virtual in p.initial_graph:
        for start, end in p.live[virtual]:
            mid = (start + end) // 2
            choices.update((((start, end),), ((start, mid), (mid, end)), ((end, end),)))
            if mid < end:
                choices.add(((start, mid), (mid + 1, end)))
    totals = Counter()
    # Reuse currently live original records and give the native routine ordinary vectors of test regions.
    header = p.reserve(24)
    storage = p.reserve(16 * max(map(len, choices)))
    for selected in sorted(choices):
        for i, (start, end) in enumerate(selected):
            p.put(storage + i * 16, "2Q", start, end)
        finish = storage + len(selected) * 16
        p.put(header, "3Q", storage, finish, finish)
        for v in sorted(p.initial_graph):
            expected = covered_live_intervals(p.live[v], selected)
            actual = p.call(COVERAGE, ((reg.UC_X86_REG_RCX, p.range_state), (reg.UC_X86_REG_RDX, header),
                                       (reg.UC_X86_REG_R8, p.live_nodes[v] + 0x28)), count=50_000) & 0xFF
            assert actual == int(expected), (v, p.live[v], selected, expected, actual)
            totals["covered" if expected else "uncovered"] += 1
    assert totals["covered"] and totals["uncovered"]
    return dict(region_combinations=len(choices), **totals)


def audit(dll, directory, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    require_avx_host()
    assert {"avx2", "fma"} <= set(Path("/proc/cpuinfo").read_text().split())
    vendor = pefile.PE(data=data, fast_load=True)
    decoder, emitter, writer = NativeX86Decoder(vendor), EmissionProbe(vendor), BranchFixupProbe(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    controls = directory / "coverage"
    controls.mkdir()
    tested_regions = coverage_controls(vendor, controls, decoder, cs, tool)
    variants, totals = [], Counter()
    for base, pressure in [("rsi", n) for n in range(len(LIVE) + 1)] + [("r13", 0)]:
        work = directory / f"{base}-{pressure}"
        work.mkdir()
        result = compare(work, base, pressure, vendor, decoder, cs, emitter, writer, tool, probe_class=RegionSaveProbe,
                         instruction_limit=16_000_000, extra_evidence=lambda p: {"refinement": p.refinement_report()})
        variants.append(result)
        detail = result["refinement"]
        totals.update(placements=len(result["outputs"]), matched_bytes=sum(o["bytes"] for o in result["outputs"]),
                      matched_blocks=result["profile_blocks"], hardware_calls=result["hardware_calls"],
                      final_eight_lane_loads=sum(result["final_eight_lane_loads"].values()),
                      removed_exclusions=detail["removed_exclusions"], saved_registers=len(result["saved"]),
                      first_pass=detail["search_passes"].get(1, 0), second_pass=detail["search_passes"].get(2, 0))
    assert len({v["source_pe_sha256"] for v in variants}) == len(variants) and totals["second_pass"]
    return dict(sha256=REFERENCE_SHA256, linked_pes=len(variants), coverage_controls=tested_regions,
                totals=dict(totals), variants=variants)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
