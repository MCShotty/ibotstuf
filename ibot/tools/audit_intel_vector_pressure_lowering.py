"""Follow Intel's definition-width selection under SIMD pressure and execute the reconstruction on the original inputs."""

import argparse
from collections import Counter
import json
from multiprocessing import get_context
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.guarded_block_layout import fix_guarded_branches
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_read_allocation import ReadCallee, lower_allocated_float_read
from ibot.reference.vector_register_interference import VIRTUAL_BASE
from ibot.reference.vector_registers import register_alias_for_bits
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_compiled_read_reconstruction import place, source_function
from .audit_intel_compiled_sibling_loads import CompiledSiblings, MODES, PE_BASE, check_hardware, without_call_displacements
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vector_constant_pressure import CASES, constant_loop
from .audit_intel_vector_logical_arithmetic import bits, from_bits, signed_inputs
from .audit_intel_vector_read_allocation import target_registers
from .audit_intel_vector_register_coloring import RETURN_TO_LOWERING
from .audit_intel_vector_register_saves import ASSIGNED_INTEGERS
from .audit_intel_vector_register_width import SELECT
from .audit_intel_vector_result_consumers import linked_models
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_integer_builders import install_methods
from .audit_intel_vectorizer_writer_layout import check_layout, measure_blocks
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_shortening import MASK64, RETURN, VTABLE
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder, register_aliases


DEFINITION = 0x85197A
WIDTH_CALLS = (0x8519D5, 0x851A1E)
WIDTH_RETURNS = (0x8519D7, 0x851A20)
AFTER_OPERAND = 0x851A35
RANGES = {"read_definition_assignment": (DEFINITION, 0x8519AC), "select_definition_alias": (0x8519CB, 0x8519E9),
          "select_and_store_operand_alias": (0x851A08, AFTER_OPERAND)}
IMAGES = ("distinct_14", "distinct_15", "distinct_16", "distinct_18", "descending_16", "cycle_14", "repeated_18")


def observe_definitions(probe, analysis, catalog):
    widths, aliases = catalog
    machine = probe.machine
    read = machine.reg_read
    assert probe.get(VTABLE + 0x1E8, "Q") == (SELECT,)
    current = None
    boundary = None
    completed = Counter()

    def visit(vm, site, size, data):
        nonlocal current, boundary
        if site == DEFINITION:
            assert current is None
            node = read(reg.UC_X86_REG_RCX)
            v, = probe.get(node + 0x20, "Q")
            if v < VIRTUAL_BASE:
                return
            statement = read(reg.UC_X86_REG_R13)
            mc, = probe.get(statement + 0x38, "Q")
            opcode, _, _, operands = probe.instruction(mc)
            root, group = probe.get(node + 0x80, "2Q")
            if v in analysis.coloring.spills:
                assert (root, group) == (MASK64, analysis.coloring.spills[v].stored_group)
            else:
                assert (root, group) == (analysis.choices[v].physical, MASK64)
            assert operands[0] == (1, v)
            current = (v, root, group, statement, mc, opcode, [])
            return
        if current is None:
            return
        v, root, group, statement, mc, opcode, selections = current
        if site in WIDTH_CALLS:
            assert read(reg.UC_X86_REG_RDI) == SELECT
            raw, width = read(reg.UC_X86_REG_RDX), read(reg.UC_X86_REG_R8)
            assert raw == (root & 0xFFFF)
            selections.append((width, register_alias_for_bits(raw, width, aliases, widths)))
        elif site in WIDTH_RETURNS:
            width, alias = selections[-1]
            assert read(reg.UC_X86_REG_AX) == alias
            if root == MASK64:
                assert site == WIDTH_RETURNS[0] and probe.instruction(mc)[-1][0] == (1, v)
                assert probe.get(statement + 0x110, "2I") == (root & 0xFFFFFFFF, v)
                boundary = dict(virtual=v, stored_group=group, setup_opcode=opcode, requested_bits=width,
                                width_input=root & 0xFFFF, returned_alias=alias, machine_operand_at_return=v)
                vm.emu_stop()
        else:
            assert site == AFTER_OPERAND and len(selections) == 2 and selections[0] == selections[1]
            width, alias = selections[0]
            assert probe.get(statement + 0x110, "2I") == (root, alias)
            assert probe.instruction(mc)[-1][0] == (1, alias)
            completed[opcode, root, width, alias] += 1
            current = None

    for site in (DEFINITION, *WIDTH_CALLS, *WIDTH_RETURNS, AFTER_OPERAND):
        machine.hook_add(UC_HOOK_CODE, visit, begin=site, end=site)
    machine.ctl_flush_tb()
    machine.emu_start(RETURN_TO_LOWERING, ASSIGNED_INTEGERS, count=8_000_000)
    assert bool(analysis.coloring.spills) == bool(boundary)
    assert read(reg.UC_X86_REG_RIP) == (WIDTH_RETURNS[0] if boundary else ASSIGNED_INTEGERS)
    records = [dict(opcode=o, physical=probe.names[r], bits=w, alias=probe.names[a], definitions=n)
               for (o, r, w, a), n in sorted(completed.items())]
    return records, boundary


def run_image(name, dll, directory, tool):
    constants = CASES[name]
    work = directory / name
    work.mkdir()
    asm = work / "loop.S"
    asm.write_text(constant_loop(constants))
    raw, image, rvas, sizes = link(work, source=asm, modes=MODES)
    vendor = pefile.PE(str(dll), fast_load=True)
    decoder = NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    caller, helper = (decode_graph(tool, decoder, cs, image, rvas[k], sizes[k]) for k in ("count_reads", "twice"))
    tables, catalog = llvm_lift_tables(tool), register_aliases(tool)
    registers = {n: int(i) for i, n in (s.split() for s in subprocess.check_output([tool, "--registers"], text=True).splitlines())}
    hm, cm, _ = linked_models(tables, helper, caller, rvas["twice"], rvas["count_reads"])
    source = source_function(caller, hm.rva)
    header, = (b.label for b in source.blocks if any(r.opcode == "VMOVPDI2DIrr" for r in b.code))
    preheader, = (b for b in caller.predecessors[header] if b != header)
    graph, analysis = lower_allocated_float_read(source, preheader, header, registers, target_registers(vendor, tables, catalog),
                                                 cm.rva, cm.settled, dict(enumerate(cm.parents)), cm.calls,
                                                 {hm.rva: ReadCallee(hm.settled, hm.outputs, hm.decoded)})
    probe = CompiledSiblings(vendor)
    install_methods(probe, vendor)
    initialize_terminal_trap(probe, vendor)
    probe.run_linked(caller, helper, rvas, "count_reads", until=RETURN_TO_LOWERING, instruction_limit=45_000_000)
    assert probe.lowered_heads == [header]
    definitions, missing = observe_definitions(probe, analysis, catalog)
    packed = analysis.allocation is not None
    if packed:
        probe.machine.emu_start(ASSIGNED_INTEGERS, RETURN, count=18_000_000)
        assert probe.machine.reg_read(reg.UC_X86_REG_RIP) == RETURN
        emitter = EmissionProbe(vendor)
        layout = check_layout(BranchFixupProbe(vendor), cs, measure_blocks(probe, emitter), False, 1, True)
    else:
        assert graph == fix_guarded_branches(source)
        assert (missing["setup_opcode"], missing["requested_bits"], missing["returned_alias"]) == ("VMOVDI2PDIrr", 32, 65535)
    inputs = image.get_memory_mapped_image()
    high = (PE_BASE + len(inputs) + 4095) & -4096
    memory = bytearray(high + 8192)
    memory[PE_BASE:PE_BASE + len(inputs)] = inputs
    source_entry = PE_BASE + cm.rva
    source_bytes = image.get_data(cm.rva, sizes["count_reads"])
    entries = {"count_reads_source": (source_entry, False)}
    outputs = []
    for start in (0x1000, high):
        body = place(graph, start, hm.rva, tool)
        if packed:
            native = probe.emit(emitter, cs, start, PE_BASE + hm.rva, layout)
            assert body == bytes.fromhex(native["code"])
        else:
            calls = [i for i in cs.disasm(body, start) if i.mnemonic == "call"]
            assert len(calls) == 3 and all(i.operands[0].imm == PE_BASE + hm.rva for i in calls)
            assert without_call_displacements(body, start, cs) == without_call_displacements(source_bytes, source_entry, cs)
        memory[start:start + len(body)] = body
        entries[f"count_reads_at_{start}"] = (start, packed)
        outputs.append(dict(placement=start, bytes=len(body), sha256=digest(body)))

    def oracle(xs, fmaf):
        return [from_bits((bits(x) + sum(constants)) & 0xFFFFFFFF) for x in xs]

    hardware = check_hardware(work, memory, entries, float_inputs=signed_inputs, array_results=oracle, observed_vector=3)
    return name, dict(source_pe_sha256=digest(raw), source_addends=constants, spills=len(analysis.coloring.spills),
                      definitions=definitions, first_unassigned=missing, result="packed" if packed else "original_scalar",
                      output_comparison="intel_widened_bytes" if packed else "linked_scalar_bytes_with_calls_relocated",
                      outputs=outputs, **hardware)


def audit(dll, work, tool):
    if digest(dll.read_bytes()) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    require_avx_host()
    _, spans = observe_instruction_ranges(dll, pefile.PE(str(dll), fast_load=True), RANGES)
    with get_context("fork").Pool(1, maxtasksperchild=1) as workers:
        cases = dict(workers.starmap(run_image, [(n, dll, work, tool) for n in IMAGES], chunksize=1))
    assert len({c["source_pe_sha256"] for c in cases.values()}) == len(IMAGES)
    assert {n for n, c in cases.items() if c["first_unassigned"]} == {"distinct_15", "distinct_16", "distinct_18", "descending_16"}
    totals = Counter()
    for c in cases.values():
        defs = sum(record["definitions"] for record in c["definitions"])
        packed = c["result"] == "packed"
        totals.update(images=1, full_definitions=defs, native_alias_returns=2 * defs + int(not packed), spills=c["spills"],
                      packed_placements=2 * int(packed), scalar_placements=2 * int(not packed),
                      intel_packed_bytes=sum(p["bytes"] for p in c["outputs"]) if packed else 0,
                      relocated_scalar_bytes=sum(p["bytes"] for p in c["outputs"]) if not packed else 0,
                      hardware_calls=c["hardware_calls"], eight_lane_results=sum(c["final_eight_lane_loads"].values()))
    return dict(sha256=REFERENCE_SHA256, ranges=spans, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        result = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(result, indent=2) + "\n")
