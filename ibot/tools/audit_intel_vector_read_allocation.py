"""Compare register lifetimes and complete output predicted before running Intel's vectorizer."""

import argparse
from collections import Counter
from functools import partial
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_RSP

from ibot.reference.vector_lift_values import resolved_call
from ibot.reference.vector_registers import register_alias_for_bits
from ibot.reference.vector_read_allocation import ReadCallee, ReadRegisterTarget, allocate_float_read
from .audit_intel_mispredict_spill_exclusions import register_classes
from .audit_intel_vector_call_snapshots import predict_function
from .audit_intel_vector_register_discovery import DISCOVER
from .audit_intel_vector_register_interference import class_tables
from .audit_intel_vector_virtual_read import VirtualReadProbe, audit as run_callers
from .audit_intel_vectorizer_callee_registers import GPR_ROOTS, VECTOR_ROOTS
from .audit_intel_vectorizer_lowering_rounding import CLASSES
from .audit_intel_vectorizer_lowering_scaffold import LOWER
from .llvm19_mc import build_encoder, register_aliases


def target_registers(vendor, tables, catalog):
    roots, descriptors = tables
    widths, aliases = catalog
    classes = tuple(register_classes(vendor))
    raw_classes = class_tables(vendor)
    candidates = tuple(tuple(roots[r] for r in group) for group in raw_classes)
    low32 = {r: register_alias_for_bits(r, 32, aliases, widths) for r in candidates[0]}
    vector256 = {r: register_alias_for_bits(r, 256, aliases, widths) for r in candidates[1]}
    return ReadRegisterTarget(roots=roots, descriptors=descriptors, candidates=candidates,
                              integer_aliases=frozenset().union(*(aliases[r] for r in raw_classes[0])),
                              discovery_integers=frozenset(r for addr, _, _, _, members in classes if addr in CLASSES for r in members),
                              export_eligible=frozenset().union(*(aliases[r] for r in (*GPR_ROOTS, *VECTOR_ROOTS))),
                              gprs=frozenset(GPR_ROOTS), partial_registers=frozenset((*classes[0][-1], *classes[7][-1])),
                              low32=low32, vector256=vector256, fallback_call_reads=(roots[0x87], roots[0x88]),
                              widths=widths)


class SourceAllocatedProbe(VirtualReadProbe):
    def __init__(self, vendor, plan, helper, caller, rvas, mode, *, tables, catalog):
        hm = predict_function(helper, rvas["twice"], tables, {})
        effect = resolved_call(hm.rva, hm.outputs, hm.first[0].entry)
        cm = predict_function(caller, rvas[mode], tables, {hm.rva: effect})
        self.prediction = allocate_float_read(plan, target_registers(vendor, tables, catalog), cm.rva, cm.settled, dict(enumerate(cm.parents)),
                                              cm.calls, {hm.rva: ReadCallee(hm.settled, hm.outputs, hm.decoded)})
        super().__init__(vendor, plan, helper, caller, rvas, mode, tables=tables)

        self.refreshes, self.source_merges = [], None
        for site in (LOWER, 0x829D70, DISCOVER):
            self.machine.hook_add(UC_HOOK_CODE, self.trace_refresh, begin=site, end=site)

    def trace_refresh(self, machine, pc, size, data):
        if pc != LOWER and self.source_merges is None:
            return
        layout = self.pointer_vector(self.function + 0x410)
        abstract = self.read_tree(self.get(self.module, "Q")[0])[self.function]
        lifted = self.read_tree(self.get(abstract, "Q")[0])
        if pc == 0x829D70:
            caller, = self.get(machine.reg_read(UC_X86_REG_RSP), "Q")
            generated = sum(row.location == 0 for b in layout for row in self.read_block_code(b))
            self.refreshes.append((caller, len(layout), generated))
            return
        merges = {(i, self.get(node + 0x110, "I")[0]): node for i, b in enumerate(layout)
                  for node in self.read_vector(lifted[b] + 0x10) if not self.get(node + 0x38, "Q")[0]}
        if pc == LOWER:
            assert self.source_merges is None
            self.source_merges = merges
        else:
            source_blocks = len(self.plan.function.blocks) - 4
            generated = sum(row.location == 0 for b in self.plan.function.blocks for row in b.code)
            expected_counts = ((1, 0), (2, 0), (3, 2), (4, 16), (4, generated))
            assert self.refreshes == [(0x8304CF if i < 4 else 0x34958C, source_blocks + delta, instructions)
                                      for i, (delta, instructions) in enumerate(expected_counts)]
            assert self.source_merges.items() <= merges.items()
            self.retained_merges = len(self.source_merges)
            self.source_merges = None

    def bindings(self, scalar_result):
        p = self.prediction
        native_merges = {b: tuple(self.get(node + 0x110, "I")[0] for node in nodes if not self.get(node + 0x38, "Q")[0])
                         for b, nodes in self.statements.items()}
        assert p.merges == native_merges, (p.merges, native_merges)
        assert p.order == self.order and p.bounds == self.bounds
        assert p.discovered == self.discovered, (p.discovered, self.discovered)
        assert p.exit_registers == self.exits, (p.exit_registers, self.exits)
        assert p.intervals == self.predicted_ranges, [(r, spans, self.predicted_ranges.get(r)) for r, spans in p.intervals.items()
                                                        if self.predicted_ranges.get(r) != spans][:3]
        assert p.regions == self.regions and p.region_registers == self.region_registers, (p.region_registers, self.region_registers)
        assert p.choices == self.choices
        assert p.allocation == super().bindings(scalar_result)
        return p.allocation

    def plan_report(self):
        p = self.prediction
        report = super().plan_report()
        return dict(**report, merge_registers={str(b): list(regs) for b, regs in sorted(p.merges.items()) if regs},
                    register_block_order=p.order, register_bounds=[p.bounds[b] for b in sorted(p.bounds)],
                    exit_registers=[self.names[r] for r in sorted(p.exit_registers)],
                    preservation_regions=p.regions, region_registers=sorted(p.region_registers), retained_source_merges=self.retained_merges,
                    refreshes=[dict(caller_rva=hex(site), blocks=count, generated_rows=rows) for site, count, rows in self.refreshes])


def audit(dll, directory, tool):
    pressured = tuple((f"pressure_{n}", "rsi", "r10", n, "") for n in (13, 14, 15))
    probe = partial(SourceAllocatedProbe, catalog=register_aliases(tool))
    report = run_callers(dll, directory, tool, probe_class=probe, extra_variants=pressured)
    counts = Counter()
    for case in report["cases"].values():
        a = case["allocation"]
        if a:
            counts.update(merge_statements=sum(map(len, a["merge_registers"].values())), preservation_regions=len(a["preservation_regions"]),
                          chosen_registers=len(a["roles"]), saved_registers=len(a["saved"]),
                          source_merges_retained=a["retained_source_merges"], refreshes=len(a["refreshes"]))
    second = [report["cases"][name]["allocation"]["search_passes"][2] for name, *_ in pressured]
    assert second == [1, 3, 5]
    counts["second_pass_choices"] = sum(second)
    report["totals"].update(counts)
    return report


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
