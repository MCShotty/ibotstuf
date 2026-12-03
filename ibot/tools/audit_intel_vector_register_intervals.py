"""Compare live intervals derived from lifted instructions with each native scan and the final emitted callers."""

import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.vector_register_intervals import register_intervals
from ibot.reference.vector_register_saves import RegisterAccesses
from ibot.reference.vector_uses import terminal_consumers
from .audit_intel_allocated_read_callers import compare
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_compiled_sibling_loads import MODES, SOURCE
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_mispredict_spill_exclusions import register_classes
from .audit_intel_pass_dispatch import REFERENCE_SHA256, read_rva
from .audit_intel_vector_register_coloring import tree_nodes
from .audit_intel_vector_register_discovery import DISCOVER, additional_definitions, ordinary_accesses, program, supply_callee_summary
from .audit_intel_vector_register_interference import AFTER_INTERFERE, native_intervals
from .audit_intel_vector_register_regions import NUMBERED, PositionProbe
from .audit_intel_vectorizer_callee_registers import GPR_ROOTS, VECTOR_ROOTS
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_terminal_consumers import LiftedUseGraph
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder


EXIT_OUTPUTS, LOCAL_SCAN, FINISH_BLOCK = 0x84E1A7, 0x84C690, 0x84D210


class IntervalProbe(PositionProbe):
    def __init__(self, vendor):
        super().__init__(vendor)
        _, aliases, _ = decode_aliases(vendor)
        self.export_eligible = frozenset().union(*(aliases[r] for r in (*GPR_ROOTS, *VECTOR_ROOTS)))
        classes = list(register_classes(vendor))
        # The partial-write predicate tests the first register class and the one at byte offset 0xe0.
        self.partial_registers = frozenset((*classes[0][-1], *classes[0xE0 // 32][-1]))
        assert read_rva(vendor, 0x3A70EC, 8)[4:] == bytes.fromhex("87000000")
        assert read_rva(vendor, 0x3A70FF, 8)[4:] == bytes.fromhex("88000000")
        self.call_inputs = tuple(self.roots[i] for i in (0x87, 0x88))
        for pc in (NUMBERED, EXIT_OUTPUTS, LOCAL_SCAN, FINISH_BLOCK):
            self.machine.hook_add(UC_HOOK_CODE, self.interval_scan, begin=pc, end=pc)

    def prepare_intervals(self):
        uses = LiftedUseGraph(self)
        self.exported, rows = set(), {}
        self.partial_writes = Counter()
        summaries = tree_nodes(self, self.discovery_state + 0x20)
        functions = self.read_tree(self.get(self.get(self.discovery_state, "Q")[0], "Q")[0])
        callee = summaries.get(functions[self.helper])
        call = (RegisterAccesses(tuple(sorted(tree_nodes(self, callee + 0x28))), tuple(sorted(tree_nodes(self, callee + 0x38))))
                if callee is not None else RegisterAccesses((), self.call_inputs))
        for b, statements in self.statements.items():
            rows[b] = []
            start = self.bounds[b][0]
            for i, node in enumerate(statements):
                if self.get(node + 0x60, "B")[0]:
                    continue
                primary, extra, reads = ordinary_accesses(self, node)
                if primary in self.export_eligible and not terminal_consumers(node, uses):
                    self.exported.add(primary)
                mc, = self.get(node + 0x38, "Q")
                if self.get(mc, "I") == (self.opcodes["CALL64pcrel32"],):
                    access = call
                else:
                    raw, = self.get(node + 0x114, "I")
                    if primary in GPR_ROOTS and raw in self.partial_registers:
                        self.partial_writes[self.names[raw]] += 1
                        primary = 0
                    access = RegisterAccesses(((primary,) if primary else ()) + extra, reads)
                rows[b].append((start + 8 * i, access))
        self.exits = frozenset(self.roots[r] for r in self.exported)
        self.predicted_ranges, self.scans = register_intervals(self.order, self.edges, self.bounds, rows,
                                                               self.discovered.registers, self.exits)
        self.finished_scans = 0

    def interval_scan(self, machine, pc, size, data):
        r = machine.reg_read
        if pc == NUMBERED:
            self.prepare_intervals()
        elif pc == EXIT_OUTPUTS:
            assert self.exported == set(additional_definitions(self, r(reg.UC_X86_REG_RBP) - 0x40))
        else:
            scan = self.scans[self.finished_scans]
            assert r(reg.UC_X86_REG_RDX) == self.lifted[scan.block], (pc, scan.block)
            header = r(reg.UC_X86_REG_R9 if pc == LOCAL_SCAN else reg.UC_X86_REG_R8)
            native = {k: self.get(n + 0x28, "q")[0] for k, n in tree_nodes(self, header).items()}
            active = {k: pos for k, pos in native.items() if pos != -1}
            if pc == LOCAL_SCAN:
                assert active == dict.fromkeys(scan.live_out, self.bounds[scan.block][1])
            else:
                assert active == scan.entry_endpoints
                self.finished_scans += 1

    def register_intervals(self, nodes):
        assert self.finished_scans == len(self.scans)
        assert self.predicted_ranges == {k: native_intervals(self, node) for k, node in nodes.items()}
        return self.predicted_ranges

    def interval_report(self):
        shapes = {}
        for r, ranges in self.predicted_ranges.items():
            for start, end in ranges:
                shapes.setdefault((r, start), set()).add(end)
        return dict(exit_registers=[self.names[r] for r in sorted(self.exits)], partial_writes=dict(self.partial_writes),
                    scan_blocks=[s.block for s in self.scans], ranges=sum(map(len, self.predicted_ranges.values())),
                    open_entry_endpoints=sum(len(s.entry_endpoints) for s in self.scans),
                    starts_with_multiple_ends=sum(len(ends) > 1 for ends in shapes.values()),
                    virtual_intervals={str(r): v for r, v in sorted(self.predicted_ranges.items()) if r >= 400})


def summary_intervals(directory, vendor, tool, decoder, cs):
    _, image, rvas, sizes = link(directory, source=SOURCE, modes=MODES)
    c, h = (decode_graph(tool, decoder, cs, image, rvas[n], sizes[n]) for n in ("count_reads", "twice"))
    records = []
    for definitions, reads in ((("R11", "ZMM4"), ("RBP", "ZMM2")), (("RBP",), ("R11", "ZMM4"))):
        p = IntervalProbe(vendor)
        initialize_terminal_trap(p, vendor)
        p.run_linked(c, h, rvas, "count_reads", until=DISCOVER)
        state = p.machine.reg_read(reg.UC_X86_REG_RCX)
        supply_callee_summary(p, state, definitions, reads)
        p.machine.emu_start(DISCOVER, AFTER_INTERFERE, count=5_000_000)
        assert p.machine.reg_read(reg.UC_X86_REG_RIP) == AFTER_INTERFERE
        records.append(dict(definitions=definitions, reads=reads, intervals=p.interval_report(),
                            rbp=p.predicted_ranges[p.register_ids["RBP"]]))
    assert records[0]["rbp"] != records[1]["rbp"]
    return records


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
    scenarios = (("original", "rsi", 0, (), ""), ("byte_write", "rsi", 0, ("movb $7, %r11b",), ""),
                 ("word_write", "rsi", 0, ("movw $7, %r11w",), ""), ("dword_write", "rsi", 0, ("movl $7, %r11d",), ""),
                 ("integer_exit", "rsi", 0, (), "movl $23, %r11d"), ("vector_exit", "rsi", 0, (), "vpxor %xmm1, %xmm1, %xmm1"),
                 ("eight_live", "rsi", 8, (), ""), ("fifteen_live", "rsi", 15, (), ""), ("alternate_base", "r13", 0, (), ""))
    variants, totals = {}, Counter()
    for name, base, pressure, prefix, tail in scenarios:
        source = program(base, pressure, prefix)
        if tail:
            anchor = "    movq %rax, (%r15)"
            assert source.count(anchor) == 1
            source = source.replace(anchor, anchor + "\n    " + tail)
        work = directory / name
        work.mkdir()
        result = compare(work, base, pressure, vendor, decoder, cs, emitter, writer, tool, probe_class=IntervalProbe,
                         instruction_limit=16_000_000, source_text=source, extra_evidence=lambda p: {"intervals": p.interval_report()})
        variants[name] = result
        info = result["intervals"]
        totals.update(ranges=info["ranges"], block_scans=len(info["scan_blocks"]), open_entry_endpoints=info["open_entry_endpoints"],
                      starts_with_multiple_ends=info["starts_with_multiple_ends"], hardware_calls=result["hardware_calls"],
                      matched_bytes=sum(o["bytes"] for o in result["outputs"]), placements=len(result["outputs"]))
    assert "R11B" in variants["byte_write"]["intervals"]["partial_writes"]
    assert "R11W" in variants["word_write"]["intervals"]["partial_writes"]
    assert "R11D" not in variants["dword_write"]["intervals"]["partial_writes"]
    original = set(variants["original"]["intervals"]["exit_registers"])
    for name, extra in (("integer_exit", "R11"), ("vector_exit", "ZMM1")):
        assert set(variants[name]["intervals"]["exit_registers"]) == original | {extra} and extra not in original
    summaries = directory / "callee-summaries"
    summaries.mkdir()
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), variants=variants,
                supplied_callee_controls=summary_intervals(summaries, vendor, tool, decoder, cs))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
