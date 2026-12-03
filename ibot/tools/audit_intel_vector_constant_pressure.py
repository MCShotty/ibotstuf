"""Compare natural SIMD register pressure and the transition into operand substitution in linked numerical loops."""

import argparse
from collections import Counter
import json
from multiprocessing import get_context
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn import x86_const as reg

from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_read_allocation import ReadCallee, allocate_float_read
from ibot.reference.vector_read_loop import plan_float_read
from ibot.reference.vector_register_interference import VIRTUAL_BASE
from .audit_intel_compiled_read_reconstruction import source_function
from .audit_intel_compiled_sibling_loads import MODES
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vector_read_allocation import target_registers
from .audit_intel_vector_register_coloring import ALLOCATE, RETURN_TO_LOWERING, RegisterColoringProbe
from .audit_intel_vector_register_discovery import DISCOVER, program
from .audit_intel_vector_register_interference import native_intervals
from .audit_intel_vector_register_saves import ASSIGNED_INTEGERS
from .audit_intel_vector_register_spills import FREE_SLOT
from .audit_intel_vector_result_consumers import linked_models
from .audit_intel_vector_virtual_read import compare_virtual_graph
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_integer_builders import install_methods
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import MASK64
from .llvm19_mc import build_encoder, register_aliases


REPLACE = 0x851690
LOOKUPS = {0x851872: ("use", reg.UC_X86_REG_R9), 0x85197A: ("definition", reg.UC_X86_REG_RCX)}
COPY_GROUP = 0x34936A
RANGES = {
    "finish_copying_an_allocation_record": (0x34934E, 0x349372),
    "enter_operand_substitution": (0x345439, ASSIGNED_INTEGERS),
    "get_assigned_register_for_use": (0x851864, 0x851886),
    "get_assigned_register_for_definition": (0x85197A, 0x85199D),
}
CASES = {f"distinct_{n}": tuple(range(1, n + 1)) for n in (1, 13, 14, 15, 16, 18)}
CASES.update(repeated_18=(1,) * 18, cycle_14=tuple(i % 14 + 1 for i in range(28)),
             descending_16=tuple(range(16, 0, -1)))


def constant_loop(constants, *, prefix=()):
    source = program("rsi", 0, prefix=prefix)
    load, store = "    vmovss (%rsi,%rax,4), %xmm0", "    vmovss %xmm0, 8(%r15)"
    assert source.count(load) == source.count(store) == 1
    additions = [f"    addl ${value}, %r11d" for value in constants]
    body = [load, "    vmovd %xmm0, %r11d", *additions, "    vmovd %r11d, %xmm3"]
    return source.replace(load, "\n".join(body)).replace(store, "    vmovss %xmm3, 8(%r15)")


class PressureProbe(RegisterColoringProbe):
    def __init__(self, vendor, plan, helper_rva):
        super().__init__(vendor)
        self.plan, self.helper_rva = plan, helper_rva
        self.first_free = {}
        self.machine.hook_add(UC_HOOK_CODE, self.verify_plan, begin=DISCOVER, end=DISCOVER)
        self.machine.hook_add(UC_HOOK_CODE, self.remember_state, begin=ALLOCATE, end=ALLOCATE)
        self.machine.hook_add(UC_HOOK_CODE, self.record_free, begin=FREE_SLOT, end=FREE_SLOT)
        install_methods(self, vendor)
        initialize_terminal_trap(self, vendor)

    def prepare_function_pair(self, *graphs):
        owner, blocks, self.helper_symbol, leaves = super().prepare_function_pair(*graphs)
        return owner, blocks, self.helper_symbol, leaves

    def verify_plan(self, machine, pc, size, data):
        self.graph_hash = compare_virtual_graph(self, self.plan.function, self.helper_rva)

    def remember_state(self, machine, pc, size, data):
        self.allocation_state = machine.reg_read(reg.UC_X86_REG_RCX)

    def record_free(self, machine, pc, size, data):
        self.first_free[self.virtual] = machine.reg_read(reg.UC_X86_REG_R15)

    def check_coloring(self, analysis, target):
        coloring = analysis.coloring
        assert tuple(self.groups) == analysis.ordered_groups
        assert self.choices == coloring.choices
        assert analysis.intervals == {v: native_intervals(self, node) for v, node in self.state_nodes.items()}
        assert self.get(self.allocation_state + 0x40, "Q") == (coloring.spill_group_count,)
        assert self.first_free == {v: s.first_unused_neighbor_slot for v, s in coloring.spills.items()}
        for kind, group in enumerate(self.groups):
            full = [(n, r) for n in (1, 2) for r in target.candidates[kind]]
            for v in group:
                choice = coloring.choices.get(v)
                if choice is None:
                    fields = (MASK64, coloring.spills[v].stored_group)
                    assert self.attempts[v] == full
                else:
                    fields = (choice.physical, MASK64)
                    assert self.attempts[v] == full[:full.index((choice.search_pass, choice.physical)) + 1]
                assert self.get(self.state_nodes[v] + 0x80, "2Q") == fields

    def operand_boundary(self, analysis):
        # Watch the original fields during the copy pass and the following operand walk.
        # Stop at the first unavailable binding before substituting it into an instruction.
        phase = "copy"
        reads, lookups, copies = Counter(), Counter(), Counter()
        boundary = None
        spill_fields = {self.state_nodes[v] + 0x88: v for v in analysis.coloring.spills}

        def watch_field(start, name):
            def record(vm, access, address, size, value, data):
                if address < start + 8 and start < address + size:
                    reads[phase, name, vm.reg_read(reg.UC_X86_REG_RIP)] += 1
            self.machine.hook_add(UC_HOOK_MEM_READ, record, begin=start - 15, end=start + 7)

        def enter(vm, pc, size, data):
            nonlocal phase
            phase = "substitution"

        def copy_group(vm, pc, size, data):
            source = vm.reg_read(reg.UC_X86_REG_R14) + 0x60
            if source in spill_fields:
                copies[spill_fields[source]] += 1

        def operand(vm, pc, size, data):
            nonlocal boundary
            kind, register = LOOKUPS[pc]
            node = vm.reg_read(register)
            key, = self.get(node + 0x20, "Q")
            if key < VIRTUAL_BASE:
                return
            assert node == self.state_nodes[key]
            lookups[kind] += 1
            if key in analysis.coloring.spills:
                statement = vm.reg_read(reg.UC_X86_REG_R13)
                mc, = self.get(statement + 0x38, "Q")
                boundary = dict(operand=kind, virtual=key, opcode=self.instruction(mc)[0])
                vm.emu_stop()

        watch_field(self.allocation_state + 0x40, "extent")
        for field in spill_fields:
            watch_field(field, "spill_group")
        self.machine.hook_add(UC_HOOK_CODE, copy_group, begin=COPY_GROUP, end=COPY_GROUP)
        self.machine.hook_add(UC_HOOK_CODE, enter, begin=REPLACE, end=REPLACE)
        for pc in LOOKUPS:
            self.machine.hook_add(UC_HOOK_CODE, operand, begin=pc, end=pc)
        blocks = self.pointer_vector(self.function + 0x410)
        before = [row for b in blocks for row in self.read_block_code(b)]
        self.machine.ctl_flush_tb()
        self.machine.emu_start(RETURN_TO_LOWERING, ASSIGNED_INTEGERS, count=8_000_000)
        finished = self.machine.reg_read(reg.UC_X86_REG_RIP) == ASSIGNED_INTEGERS
        assert phase == "substitution" and finished == (boundary is None) == (not analysis.coloring.spills)
        assert blocks == self.pointer_vector(self.function + 0x410)
        after = [row for b in blocks for row in self.read_block_code(b)]
        changed = 0
        for old, new in zip(before, after, strict=True):
            assert (old.opcode, old.flags, old.location) == (new.opcode, new.flags, new.location)
            for a, b in zip(old.operands, new.operands, strict=True):
                if a != b:
                    assert a[0] == b[0] == 1 and a[1] >= VIRTUAL_BASE and 0 < b[1] < VIRTUAL_BASE
                    changed += 1
        expected = Counter({("copy", "spill_group", COPY_GROUP): len(analysis.coloring.spills)}) if analysis.coloring.spills else Counter()
        assert reads == expected and copies == Counter(analysis.coloring.spills.keys()), (reads, copies)
        return dict(completed=finished, first_unassigned=boundary, virtual_lookups=dict(lookups),
                    replaced_operands=changed, instruction_rows=len(before),
                    field_reads=[dict(phase=ph, field=f, instruction=hex(pc), count=n) for (ph, f, pc), n in sorted(reads.items())])


def run_image(name, dll, directory, tool):
    constants = CASES[name]
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor = pefile.PE(data=data, fast_load=True)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    decoder = NativeX86Decoder(vendor)
    work = directory / name
    work.mkdir()
    src = work / "loop.S"
    src.write_text(constant_loop(constants))
    raw, image, rvas, sizes = link(work, source=src, modes=MODES)
    caller, helper = (decode_graph(tool, decoder, cs, image, rvas[n], sizes[n]) for n in ("count_reads", "twice"))
    tables = llvm_lift_tables(tool)
    target = target_registers(vendor, tables, register_aliases(tool))
    hm, cm, _ = linked_models(tables, helper, caller, rvas["twice"], rvas["count_reads"])
    header, = (b for b, rows in enumerate(caller.blocks) if any(row.instruction.opcode == "VMOVPDI2DIrr" for row in rows))
    actual_scalar = [row.instruction for row in caller.blocks[header][2:-4]]
    assert [(row.opcode, row.operands[2][1]) for row in actual_scalar] == [("ADD32ri8", n) for n in constants]
    preheader, = (b for b in caller.predecessors[header] if b != header)
    names = subprocess.check_output([tool, "--registers"], text=True).splitlines()
    registers = {name: int(i) for i, name in (line.split() for line in names)}
    plan = plan_float_read(source_function(caller, rvas["twice"]), preheader, header, registers)
    analysis = allocate_float_read(plan, target, cm.rva, cm.settled, dict(enumerate(cm.parents)), cm.calls,
                                   {hm.rva: ReadCallee(hm.settled, hm.outputs, hm.decoded)}, inspect_spills=True)
    p = PressureProbe(vendor, plan, rvas["twice"])
    p.run_linked(caller, helper, rvas, "count_reads", until=RETURN_TO_LOWERING, instruction_limit=45_000_000)
    assert p.lowered_heads == [header]
    p.check_coloring(analysis, target)
    setup = plan.function.blocks[-2].code
    values = {row.operands[0][1]: setup[i - 2].operands[1][1] for i, row in enumerate(setup) if row.opcode == "VBROADCASTSSYrr"}
    assert list(values.values()) == list(dict.fromkeys(constants))
    spills = [dict(virtual=v, constant=values.get(v), first_free=s.first_unused_neighbor_slot, stored_group=s.stored_group)
              for v, s in analysis.coloring.spills.items()]
    boundary = p.operand_boundary(analysis)
    assert (analysis.allocation is None) == bool(spills)
    assert [s["constant"] for s in spills] == list(dict.fromkeys(constants))[14:]
    if spills:
        assert boundary["first_unassigned"]["operand"] == "definition"
        assert boundary["first_unassigned"]["virtual"] == spills[0]["virtual"]
    return name, dict(source_pe_sha256=digest(raw), virtual_graph_sha256=p.graph_hash, source_addends=constants,
                      distinct_broadcasts=len(values), ordered_groups=analysis.ordered_groups, assignments=len(p.choices),
                      candidate_visits=sum(map(len, p.attempts.values())), live_intervals=sum(map(len, analysis.intervals.values())),
                      spill_extent=analysis.coloring.spill_group_count, spills=spills, substitution=boundary)


def audit(dll, directory, tool):
    if digest(dll.read_bytes()) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor = pefile.PE(str(dll), fast_load=True)
    ins, spans = observe_instruction_ranges(dll, vendor, RANGES)
    assert ins[COPY_GROUP].op_str == "rax, qword ptr [r14 + 0x60]"
    assert [ins[pc].op_str for pc in LOOKUPS] == ["r9, qword ptr [r9 + 0x80]", "r15, qword ptr [rcx + 0x80]"]
    with get_context("fork").Pool(1, maxtasksperchild=1) as workers:
        cases = dict(workers.starmap(run_image, [(n, dll, directory, tool) for n in CASES], chunksize=1))
    assert len({c["source_pe_sha256"] for c in cases.values()}) == len(cases)
    totals = Counter()
    for case in cases.values():
        obs = case["substitution"]
        totals.update(images=1, source_adds=len(case["source_addends"]), broadcasts=case["distinct_broadcasts"],
                      assignments=case["assignments"], candidate_visits=case["candidate_visits"],
                      live_intervals=case["live_intervals"], spills=len(case["spills"]), spill_images=bool(case["spills"]),
                      complete_substitutions=obs["completed"], replaced_operands=obs["replaced_operands"])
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
