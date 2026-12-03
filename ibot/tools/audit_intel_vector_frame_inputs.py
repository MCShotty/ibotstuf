"""Trace allocation fields and the register list used to build complete, physically assigned vector frames."""

import argparse
from collections import Counter
import json
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn import x86_const as reg

from ibot.reference.vector_register_interference import VIRTUAL_BASE
from ibot.reference.vector_register_saves import register_save_plan
from ibot.reference.vector_registers import register_alias_for_bits
from .audit_intel_allocated_read_callers import SAVE_BUILDER
from .audit_intel_compiled_sibling_loads import CompiledSiblings, MODES
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vector_constant_pressure import COPY_GROUP, LOOKUPS, REPLACE, constant_loop
from .audit_intel_vector_register_coloring import ALLOCATE, RETURN_TO_LOWERING, tree_nodes, vector_bounds
from .audit_intel_vector_register_discovery import program
from .audit_intel_vector_register_saves import ASSIGNED_INTEGERS, REFINE
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_integer_builders import install_methods
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import MASK64
from .llvm19_mc import build_encoder, register_aliases


COPY, DESTROY_COPY, COPY_PHYSICAL, USE_COPIED_PHYSICAL = 0x349140, 0x3490F0, 0x34934E, 0x3454AA
AFTER_DESTROY = (0x3452DE, 0x345703)
RECORD_TEARDOWN = 0x346603
PHASES = {REPLACE: "operand_substitution", ASSIGNED_INTEGERS: "preservation_selection", 0x345759: "assemble_save_list",
          SAVE_BUILDER: "build_frames", 0x345A77: "finish_caller"}
RANGES = {"copy_fields": (COPY_PHYSICAL, 0x349372), "select_virtual_assignment": (0x345470, 0x3454BB),
          "destroy_first_copy": (0x3452D2, AFTER_DESTROY[0]), "destroy_selection_copy": (0x3456F7, AFTER_DESTROY[1]),
          "pass_register_list_to_frame_builder": (0x345A56, 0x345A77), "release_allocation_records": (RECORD_TEARDOWN, 0x34662D)}


def sources():
    return {
        "plain": program("rsi", 0),
        "integer_pressure": program("r13", 14, bound="r11", scratch=("r10d", "r10b")),
        "one_constant": constant_loop((1,)),
        "fourteen_constants": constant_loop(tuple(range(1, 15))),
        "earlier_vector_reads": constant_loop(tuple(range(1, 15)), prefix=("vtestps %ymm1, %ymm2",)),
        "reused_constants": constant_loop((2, 5, 7) * 5),
    }


class RecordTrace:
    def __init__(self, probe, allocator, regions, catalog):
        self.p = probe
        nodes = tree_nodes(probe, allocator + 0x10)
        self.virtuals = {v: node for v, node in nodes.items() if v >= VIRTUAL_BASE}
        self.assignments = {v: probe.get(n + 0x80, "Q")[0] for v, n in self.virtuals.items()}
        assert MASK64 not in self.assignments.values() and probe.get(allocator + 0x40, "Q") == (0,)
        assert all(probe.get(n + 0x88, "Q") == (MASK64,) for n in self.virtuals.values())
        self.preserved = frozenset(tree_nodes(probe, regions))
        self.exempt = frozenset(tree_nodes(probe, allocator + 0x78)) | frozenset(tree_nodes(probe, allocator + 0x88))
        widths, aliases = catalog
        roots = self.preserved | frozenset(self.assignments.values())
        stack_aliases = {r: register_alias_for_bits(r, 256, aliases, widths) for r in roots if probe.names[r].startswith("ZMM")}
        self.expected = register_save_plan(self.preserved, self.assignments.values(), self.exempt, stack_aliases)
        self.copy = probe.machine.reg_read(reg.UC_X86_REG_RBP) + 0x1D8
        self.fields = {node + offset: (v, kind) for v, node in self.virtuals.items()
                       for offset, kind in ((0x80, "physical"), (0x88, "group"))}
        self.fields.update({allocator + 0x40: (None, "extent"), self.copy + 0x58: (None, "copied_physical"),
                            self.copy + 0x60: (None, "copied_group")})
        self.phase = "initial_scan"
        self.copied = None
        self.destroy_return = None
        self.destroyed = Counter()
        self.seen_phases = [self.phase]
        self.field_reads, self.by_virtual = Counter(), Counter()
        self.observed_saves = None

    def phase_or_copy(self, vm, pc, size, data):
        r = vm.reg_read
        if pc == COPY:
            if r(reg.UC_X86_REG_RCX) == self.copy:
                assert self.destroy_return is None and self.copied is None
                self.copied = self.fields.get(r(reg.UC_X86_REG_RDX) + 0x58, (None, ""))[0]
        elif pc == DESTROY_COPY:
            if r(reg.UC_X86_REG_RCX) == self.copy:
                self.destroy_return, = self.p.get(r(reg.UC_X86_REG_RSP), "Q")
                assert self.destroy_return in AFTER_DESTROY
        elif pc in AFTER_DESTROY:
            assert pc == self.destroy_return
            if self.copied is not None:
                self.destroyed[self.phase, self.copied] += 1
            self.copied = self.destroy_return = None
        else:
            self.phase = PHASES[pc]
            self.seen_phases.append(self.phase)
            if pc == SAVE_BUILDER:
                self.observed_saves = tuple(self.p.get(i, "Q")[0] for i in vector_bounds(self.p, r(reg.UC_X86_REG_R8), 8))
                assert self.observed_saves == self.expected

    def observe_read(self, vm, access, address, size, value, data):
        for start in range(address & -8, address + size, 8):
            if start not in self.fields:
                continue
            virtual, field = self.fields[start]
            if field in ("copied_physical", "copied_group"):
                virtual = self.copied
                if virtual is None:
                    continue
                if field == "copied_physical":
                    assert self.p.get(start, "Q") == (self.assignments[virtual],)
            pc = vm.reg_read(reg.UC_X86_REG_RIP)
            self.field_reads[self.phase, field, pc] += 1
            self.by_virtual[self.phase, field, pc, virtual] += 1

    def run(self):
        p = self.p
        for pc in (*PHASES, COPY, DESTROY_COPY, *AFTER_DESTROY):
            p.machine.hook_add(UC_HOOK_CODE, self.phase_or_copy, begin=pc, end=pc)
        # Unicorn filters on the read's start address. Include a full 64-byte vector and merge overlapping hooks.
        windows = []
        for field in sorted(self.fields):
            low, high = field - 63, field + 7
            if windows and low <= windows[-1][1] + 1:
                windows[-1][1] = high
            else:
                windows.append([low, high])
        for low, high in windows:
            p.machine.hook_add(UC_HOOK_MEM_READ, self.observe_read, begin=low, end=high)
        p.machine.ctl_flush_tb()
        p.machine.emu_start(RETURN_TO_LOWERING, RECORD_TEARDOWN, count=25_000_000)
        assert p.machine.reg_read(reg.UC_X86_REG_RIP) == RECORD_TEARDOWN
        assert self.seen_phases == ["initial_scan", *PHASES.values()]
        assert self.copied is None and self.destroy_return is None
        assert self.destroyed == Counter((phase, v) for phase in ("initial_scan", "preservation_selection") for v in self.virtuals)
        copies = [(phase, field, pc) for phase in ("initial_scan", "preservation_selection")
                  for field, pc in (("physical", COPY_PHYSICAL), ("group", COPY_GROUP))]
        copies.append(("preservation_selection", "copied_physical", USE_COPIED_PHYSICAL))
        for phase, field, pc in copies:
            assert all(self.by_virtual[phase, field, pc, v] == 1 for v in self.virtuals)
        substitution = {("operand_substitution", "physical", pc) for pc in LOOKUPS}
        assert self.field_reads.keys() == set(copies) | substitution
        assert self.observed_saves is not None
        expected = [p.names[r] for r in self.observed_saves]
        entries = [(site, "save", expected) for site in (0x85240F, 0x8522D0)]
        exits = [(site, "restore", list(reversed(expected))) for site in (0x852D21, 0x852780)]
        for site, kind, names in (*entries, *exits):
            assert [r for action, address, r in p.stack_ops if address == site and action == kind] == names
        assert len(p.stack_ops) == 4 * len(expected)
        return dict(virtuals=len(self.virtuals), assigned_roots=sorted({p.names[r] for r in self.assignments.values()}),
                    exempt_assigned_roots=sorted(p.names[r] for r in self.exempt.intersection(self.assignments.values())),
                    region_preserves=sorted(p.names[r] for r in self.preserved), saved_registers=expected,
                    copies_observed_through_destruction=sum(self.destroyed.values()),
                    stages=self.seen_phases, field_reads=[dict(phase=s, field=f, pc=hex(pc), count=n)
                                                          for (s, f, pc), n in sorted(self.field_reads.items())],
                    save_operations=len(p.stack_ops))


def run_image(name, source, dll, directory, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor = pefile.PE(data=data, fast_load=True)
    work = directory / name
    work.mkdir()
    assembly = work / "loop.S"
    assembly.write_text(source)
    raw, image, rvas, sizes = link(work, source=assembly, modes=MODES)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    decoder = NativeX86Decoder(vendor)
    caller, helper = (decode_graph(tool, decoder, cs, image, rvas[n], sizes[n]) for n in ("count_reads", "twice"))
    probe = CompiledSiblings(vendor)
    install_methods(probe, vendor)
    initialize_terminal_trap(probe, vendor)
    states = {}

    def state(vm, pc, size, data):
        states[pc] = vm.reg_read(reg.UC_X86_REG_RCX if pc == ALLOCATE else reg.UC_X86_REG_RDX)

    for site in (REFINE, ALLOCATE):
        probe.machine.hook_add(UC_HOOK_CODE, state, begin=site, end=site)
    probe.run_linked(caller, helper, rvas, "count_reads", until=RETURN_TO_LOWERING, instruction_limit=45_000_000)
    result = RecordTrace(probe, states[ALLOCATE], states[REFINE], register_aliases(tool)).run()
    return name, dict(source_pe_sha256=digest(raw), **result)


def audit(dll, directory, tool):
    if digest(dll.read_bytes()) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor = pefile.PE(str(dll), fast_load=True)
    ins, spans = observe_instruction_ranges(dll, vendor, RANGES)
    assert ins[USE_COPIED_PHYSICAL].op_str == "rsi, qword ptr [rbp + 0x230]"
    assert ins[0x345A72].op_str == hex(SAVE_BUILDER)
    assert all(ins[end - 5].op_str == hex(DESTROY_COPY) for end in AFTER_DESTROY)
    with get_context("fork").Pool(1, maxtasksperchild=1) as workers:
        cases = dict(workers.starmap(run_image, [(n, s, dll, directory, tool) for n, s in sources().items()], chunksize=1))
    assert len({case["source_pe_sha256"] for case in cases.values()}) == len(cases)
    totals = Counter()
    for case in cases.values():
        reads = case["field_reads"]
        totals.update(images=1, virtuals=case["virtuals"], saved_registers=len(case["saved_registers"]),
                      save_and_restore_operations=case["save_operations"], copies_observed_through_destruction=case["copies_observed_through_destruction"],
                      group_copies=sum(r["count"] for r in reads if r["field"] == "group"),
                      physical_field_copies=sum(r["count"] for r in reads if r["field"] == "physical" and r["phase"] != "operand_substitution"),
                      physical_operand_reads=sum(r["count"] for r in reads if r["phase"] == "operand_substitution"),
                      copied_physical_selections=sum(r["count"] for r in reads if r["field"] == "copied_physical"),
                      copied_group_reads=sum(r["count"] for r in reads if r["field"] == "copied_group"),
                      extent_reads=sum(r["count"] for r in reads if r["field"] == "extent"))
    assert totals["group_copies"] == totals["physical_field_copies"] == totals["copies_observed_through_destruction"] == 2 * totals["virtuals"]
    assert totals["copied_physical_selections"] == totals["virtuals"]
    return dict(sha256=REFERENCE_SHA256, ranges=spans, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        work = Path(temp)
        report = audit(args.dll, work, build_encoder(work))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
