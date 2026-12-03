"""Follow a decoded numerical caller through virtual lowering, allocation, branch repair and execution."""

import argparse
from collections import Counter
from functools import partial
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE

from ibot.reference.guarded_block_layout import SYMBOL
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.x86_shortening import Instruction
from .audit_intel_compiled_read_reconstruction import programs
from .audit_intel_compiled_vectorizer_admission import SOURCE, digest
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_callee_screen import assembly, modify_helper
from .audit_intel_vector_lift_operands import DecodedOperandProbe
from .audit_intel_vector_register_coloring import ALLOCATE
from .audit_intel_vector_register_discovery import DISCOVER, program
from .audit_intel_vector_sibling_callee_emission import sibling_decisions
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder, instruction_flags


def compare_virtual_graph(probe, graph, helper_rva):
    """Compare every block, edge and instruction against the original virtual graph."""
    layout = probe.pointer_vector(probe.function + 0x410)
    labels = dict(zip(layout, graph.layout, strict=True))
    symbols = {probe.get(block + 0x70, "Q")[0]: label for block, label in labels.items()}
    symbols[probe.helper_symbol] = helper_rva
    owned = probe.pointer_vector(probe.function + 0x3E0)
    assert tuple(labels[block] for block in owned) == tuple(b.label for b in graph.blocks)
    records = []
    for ptr, b in zip(owned, graph.blocks, strict=True):
        children = probe.pointer_vector(ptr + 0x28)
        scores, = probe.get(ptr + 0x38, "Q")
        edges = [(labels[c], *probe.get(scores + 16 * j, "2Q")) for j, c in enumerate(children)]
        assert probe.get(ptr + 0x98, "Q") == (b.count,)
        assert edges == [(e.target, e.samples, e.misses) for e in b.successors]
        actual = []
        for row in probe.read_block_code(ptr):
            operands = tuple((k, symbols[probe.get(v + 0x10, "Q")[0]] if k == SYMBOL else v) for k, v in row.operands)
            actual.append(Instruction(row.opcode, row.flags, row.location, operands))
        assert tuple(actual) == b.code, (b.label, [(a, e) for a, e in zip(actual, b.code) if a != e])
        records.append((b.label, b.count, edges, actual))
    return digest(json.dumps(records, separators=(",", ":")).encode())


class VirtualReadProbe(DecodedOperandProbe):
    def __init__(self, vendor, plan, helper, caller, rvas, mode, *, tables):
        super().__init__(vendor, tables)
        self.plan, self.helper_rva = plan, rvas["twice"]
        self.machine.hook_add(UC_HOOK_CODE, self.compare_plan, begin=DISCOVER, end=DISCOVER)
        self.machine.hook_add(UC_HOOK_CODE, self.compare_roles, begin=ALLOCATE, end=ALLOCATE)

    def compare_plan(self, machine, pc, size, data):
        self.shape_hash = compare_virtual_graph(self, self.plan.function, self.helper_rva)

    def compare_roles(self, machine, pc, size, data):
        # The independent lowering supplies the role IDs used by the assignment model.
        expected = self.plan.temporaries._asdict()
        expected.update((f"broadcast_{i}", r) for i, r in enumerate(self.plan.broadcasts))
        expected.update((f"arithmetic_{i}", r) for i, r in enumerate(self.plan.arithmetic_temporaries))
        assert self.virtual_bindings == expected
        self.virtual_bindings = expected

    def plan_report(self):
        blocks = self.plan.function.blocks
        return dict(virtual_graph_sha256=self.shape_hash, virtual_graph_blocks=len(blocks),
                    virtual_graph_rows=sum(len(b.code) for b in blocks),
                    generated_rows=sum(row.location == 0 for b in blocks for row in b.code),
                    live_intervals=sum(map(len, self.predicted_ranges.values())), search_passes=self.passes)


def audit(dll, directory, tool, *, probe_class=VirtualReadProbe, extra_variants=()):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    require_avx_host()
    assert {"avx2", "fma"} <= set(Path("/proc/cpuinfo").read_text().split())
    vendor = pefile.PE(data=data, fast_load=True)
    tables, flags = llvm_lift_tables(tool), instruction_flags(tool)
    opcodes = {name: i for i, name in enumerate(flags)}
    registers = {name: int(n) for n, name in (line.split() for line in subprocess.check_output([tool, "--registers"], text=True).splitlines())}
    roots = {name: tables[0][n] for name, n in registers.items()}
    variants = (("baseline", "rsi", "r10", 0, ""), ("four_live", "rsi", "r10", 4, ""),
                ("eight_live", "rsi", "r10", 8, ""), ("twelve_live", "rsi", "r10", 12, ""),
                ("alternate", "r13", "r11", 0, ""), ("alternate_eight", "r13", "r11", 8, ""),
                ("ineligible_callee", "r13", "r11", 8, assembly("movl (%%rbx), %%r10d")), *extra_variants)
    cases, totals = {}, Counter()
    for name, base, bound, pressure, extra_load in variants:
        work = directory / name
        work.mkdir()
        kernel = work / SOURCE.name
        kernel.write_text(SOURCE.read_text())
        if extra_load:
            modify_helper(kernel, 8, extra_load)
        scratch = ("r10d", "r10b") if bound == "r11" else ("r11d", "r11b")
        source = program(base, pressure, bound=bound, scratch=scratch)
        screens = []

        def admit(hp, fp, h_rva, f_rva, image, cs):
            screen, selection, filters = sibling_decisions(tables, roots, opcodes, flags, hp, fp, h_rva, f_rva, image, cs)
            screens.append(screen.admitted)
            return selection, filters

        record = programs(vendor, work, tool, base, bound, registers, source_text=source, kernel_source=kernel,
                          admission=admit, packed_probe=partial(probe_class, tables=tables))
        allocation = record["allocation"]
        assert screens == [not extra_load] * 2
        assert (allocation is not None) == (not extra_load)
        record["live_gprs_requested"] = pressure
        totals.update(images=1, hardware_calls=record["hardware_calls"])
        for case in record["cases"].values():
            totals.update(callers=1, candidates=len(case["selected"]), widened=len(case["lowered"]), placements=len(case["outputs"]),
                          matched_bytes=sum(x["matched_bytes"] for x in case["outputs"]))
        if allocation is not None:
            totals.update(virtual_graph_blocks=allocation["virtual_graph_blocks"], virtual_graph_rows=allocation["virtual_graph_rows"],
                          generated_rows=allocation["generated_rows"], live_intervals=allocation["live_intervals"],
                          assigned_temporaries=len(allocation["roles"]))
        cases[name] = record
    assert len({c["source_pe_sha256"] for c in cases.values()}) == len(variants)
    assert cases["alternate_eight"]["cases"]["count_reads"]["source_sha256_without_call_displacements"] == (
        cases["ineligible_callee"]["cases"]["count_reads"]["source_sha256_without_call_displacements"])
    assert len({tuple(r[1] for r in c["allocation"]["roles"].values()) for c in cases.values() if c["allocation"]}) > 2
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
