"""Compare a source-driven read-loop reconstruction with Intel's complete emitted Windows callers."""

import argparse
from collections import Counter
import gc
from itertools import product
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile

from ibot.reference.control_flow import Edge, EdgeKind
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.direct_call_image import emit_guarded_call_image
from ibot.reference.guarded_block_layout import SYMBOL, fix_guarded_branches
from ibot.reference.llvm_split_replay import encode_fixed_rows, encoding_key
from ibot.reference.translation_metadata import apply_runtime_relocations
from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_read_loop import ReadLoopAllocation, assign_float_read, lower_float_read, plan_float_read, read_loop_invariants
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_compiled_sibling_loads import CompiledSiblings, MODES, PE_BASE, SOURCE, check_hardware, without_call_displacements
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_compiled_vectorizer_filter import profile
from .audit_intel_indexed_vectorizer_filter import KERNEL_SOURCE, link
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_result_consumers import linked_models
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_writer_layout import check_layout, measure_blocks
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder


def source_function(graph, helper_rva, *, block_profile=None):
    labels = {body[0].address: i for i, body in enumerate(graph.blocks)}
    heads = [i for i, ps in enumerate(graph.predecessors) if i in ps]
    visits, counts = block_profile if block_profile is not None else profile(graph, *heads)
    blocks = []
    for i, (body, targets) in enumerate(zip(graph.blocks, graph.successors, strict=True)):
        rows = []
        for source in body:
            row = source.instruction
            target = source.direct_target()
            if target is not None:
                if row.opcode == "CALL64pcrel32":
                    assert target == helper_rva
                    symbol = target
                else:
                    symbol = labels[target]
                row = row._replace(operands=((SYMBOL, symbol), *row.operands[1:]))
            rows.append(row)
        kinds = (EdgeKind.TAKEN, EdgeKind.FALLTHROUGH) if len(targets) == 2 else (EdgeKind.FALLTHROUGH,) * len(targets)
        edges = tuple(Edge(t, k, counts[i, t], 0) for t, k in zip(targets, kinds, strict=True))
        blocks.append(DecodedBlock(i, tuple(rows), visits[i], edges))
    return DecodedFunction(0, tuple(blocks), tuple(range(len(blocks))), visits[0])


def read_result_used(cs, image, graph, header, register_roots=None):
    """Check for an exit read of a computed result, accounting for writes and physical register aliases."""
    def families(row, operands):
        names = (row.reg_name(r) for r in operands)
        if register_roots is None:
            return {name[3:] for name in names if name.startswith(("xmm", "ymm", "zmm"))}
        return {register_roots[name] for name in names if name in register_roots}

    loop = graph.blocks[header]
    destinations = set()
    for source in loop[:-3]:
        ins = next(cs.disasm(image.get_data(source.address, source.size), source.address))
        assert ins.operands[0].type == capstone.x86.X86_OP_REG
        destinations.update(families(ins, (ins.operands[0].reg,)))

    # The matched sources have a single terminal block after the read loop.
    exit_block = graph.successors[header][1]
    assert not graph.successors[exit_block]
    for source in graph.blocks[exit_block]:
        row = next(cs.disasm(image.get_data(source.address, source.size), source.address))
        assert not row.group(capstone.CS_GRP_CALL)
        read, written = row.regs_access()
        if destinations & families(row, read):
            return True
        destinations.difference_update(families(row, written))
    return False


def compare_profiles(probe, modeled):
    native = probe.pointer_vector(probe.function + 0x410)
    assert len(native) == len(modeled.layout)
    label = dict(zip(native, modeled.layout, strict=True))
    expected = {b.label: b for b in modeled.blocks}
    profiles = []
    for ptr in native:
        block = expected[label[ptr]]
        assert probe.get(ptr + 0x98, "Q") == (block.count,)
        targets = probe.pointer_vector(ptr + 0x28)
        scores, = probe.get(ptr + 0x38, "Q")
        observed = sorted((label[t], *probe.get(scores + 16 * i, "2Q")) for i, t in enumerate(targets))
        assert observed == sorted((edge.target, edge.samples, edge.misses) for edge in block.successors)
        profiles.append((block.label, block.count, observed))
    return profiles


def place(function, entry, helper_rva, encoder):
    label = function.entry
    rows = [row for b in function.blocks for row in b.code]
    fixed = encode_fixed_rows(rows, encoder)
    result = emit_guarded_call_image({label: function}, (label,), {}, lambda row: fixed[encoding_key(row)], alignment=1,
                                     block_symbols={label: {i: i for i in function.layout}},
                                     source_rvas={helper_rva: helper_rva}, original_address_tag=None, translated_rva=entry)
    data = bytearray(result.image.code)
    assert apply_runtime_relocations(data, result.image.relocations, result.original_relocations, PE_BASE, entry)
    assert len(result.original_relocations) == 3
    return bytes(data)


def programs(vendor, directory, tool, base, bound, registers, *, kernel_source=KERNEL_SOURCE, helper_loads=16,
             admission=None, source_text=None, packed_probe=None, observed_vector=0, lane_result=None, float_inputs=None,
             array_results=None, instruction_limit=16_000_000, execute_corrected_index=False, preserved_vectors=(),
             packed_exit_lanes=None):
    """Compare Intel's bytes at each placement. Optionally execute the source-correct index restore on hardware."""
    if execute_corrected_index and packed_probe is None:
        raise ValueError("The index-restore comparison requires a source-derived allocation")
    source = SOURCE
    if source_text is not None:
        source = directory / "read_loops.S"
        source.write_text(source_text)
    elif base != "rsi" or bound != "r10":
        source = directory / "read_loops.S"
        definitions = [f"#define {old} {new}" for old, new in (("rsi", base), ("r10", bound)) if old != new]
        source.write_text("\n".join((*definitions, SOURCE.read_text())))
    binary, image, rvas, sizes = link(directory, source=source, modes=MODES, kernel_source=kernel_source, loads=helper_loads)
    mapper, writer, emitter = NativeX86Decoder(vendor), BranchFixupProbe(vendor), EmissionProbe(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    helper = decode_graph(tool, mapper, cs, image, rvas["twice"], sizes["twice"])
    tables = llvm_lift_tables(tool) if packed_probe is not None else None
    register_roots = {name.lower(): tables[0][r] for name, r in registers.items()} if tables is not None else None
    allocation = None
    if packed_probe is None:
        # The original post-allocation comparison uses this measured assignment.
        resume = {"rsi": "RDI", "r13": "RSI"}[base]
        saved = sorted(("RCX", resume, "RDX", "R15"), key=registers.__getitem__)
        binding = ReadLoopAllocation(*(registers[r] for r in ("RCX", "ECX", resume, "EDX", "RAX", "YMM0")),
                                     tuple(registers[r] for r in saved))
        allocation = dict(rounded="RCX", resume_index=resume, packed_count="EDX", packed_index="RAX",
                          packed_result="YMM0", saved=saved)
    mapped = image.get_memory_mapped_image()
    high = (PE_BASE + len(mapped) + 0xFFF) & -0x1000
    memory = bytearray(high + 0x2000)
    memory[PE_BASE:PE_BASE + len(mapped)] = mapped
    cases, entries = {}, {}
    for index, mode in enumerate(MODES):
        graph = decode_graph(tool, mapper, cs, image, rvas[mode], sizes[mode])
        header, = (i for i, block in enumerate(graph.blocks) if i in graph.predecessors[i]
                   and not any(row.instruction.opcode == "CALL64pcrel32" for row in block))
        preheader, = (p for p in graph.predecessors[header] if p != header)
        source = source_function(graph, rvas["twice"])
        live = read_result_used(cs, image, graph, header, register_roots)
        selection, filters = None, {}
        packed = not live
        if admission is not None:
            selection, filters = admission(helper, graph, rvas["twice"], rvas[mode], image, cs)
            retained = [b for b, verdict in filters.items() if verdict.survives]
            assert not retained or retained == [header]
            packed = bool(retained)
        plan = None
        if packed and packed_probe is not None:
            _, model, _ = linked_models(tables, helper, graph, rvas["twice"], rvas[mode])
            invariants = read_loop_invariants(header, model.settled[header].entry, model.decoded, registers, tables[0])
            plan = plan_float_read(source, preheader, header, registers, invariant_sources=invariants,
                                   replay_original_round_source=True, replay_original_float_to_int=True)
            probe = packed_probe(vendor, plan, helper, graph, rvas, mode)
        else:
            probe = CompiledSiblings(vendor)
        initialize_terminal_trap(probe, vendor)
        original_pass = probe.run_linked(graph, helper, rvas, mode, selection=selection, expected_packed=packed,
                                         expected_packed_body=tuple(row.opcode for row in plan.function.blocks[-1].code) if plan else None,
                                         instruction_limit=instruction_limit)
        assert bool(original_pass["lowered_loop_rvas"]) == packed
        if admission is not None:
            assert probe.returned_gates == [gate for verdict in filters.values() for gate in verdict.returns]
        if plan is not None:
            scalar_result = graph.blocks[header][0].instruction.operands[0][1]
            binding = probe.bindings(scalar_result)
            saved = [probe.names[r] for r in binding.saved]
            allocation = dict(roles=probe.allocation_report["roles"], saved=saved, **probe.plan_report())
            modeled = assign_float_read(plan, registers, binding, replay_original_saves=True)
        elif packed:
            modeled = lower_float_read(source, preheader, header, registers, binding, replay_original_saves=True,
                                       replay_original_round_source=True, replay_original_float_to_int=True)
        else:
            modeled = fix_guarded_branches(source)
        corrected = assign_float_read(plan, registers, binding) if execute_corrected_index and plan is not None else None
        bypass_saves = [name for operation, site, name in probe.stack_ops if operation == "save" and site == 0x85240F]
        assert bypass_saves == (saved if packed else [])
        profiles = compare_profiles(probe, modeled)
        original_layout = check_layout(writer, cs, measure_blocks(probe, emitter), False, 1, True)
        entries[mode + "_source"] = PE_BASE + rvas[mode], False
        outputs = []
        for direction, placement in (("below", 0x1000), ("above", high)):
            entry = placement + index * 0x800
            rebuilt = place(modeled, entry, rvas["twice"], tool)
            original = probe.emit(emitter, cs, entry, PE_BASE + rvas["twice"], original_layout)
            expected = bytes.fromhex(original["code"])
            if rebuilt != expected:
                at = next((n for n, (a, b) in enumerate(zip(rebuilt, expected)) if a != b), min(len(rebuilt), len(expected)))
                raise AssertionError(f"{base}/{bound} {mode} {direction} differs at {at:#x} "
                                     f"({len(rebuilt)} vs {len(expected)} bytes): {rebuilt[at:at+8].hex()} vs {expected[at:at+8].hex()}")
            executed = place(corrected, entry, rvas["twice"], tool) if corrected is not None else rebuilt
            assert max(len(rebuilt), len(executed)) < 0x800
            memory[entry:entry + len(executed)] = executed
            entries[mode + "_" + direction] = entry, packed
            outputs.append(dict(placement=entry, matched_bytes=len(rebuilt), sha256=digest(rebuilt)))
            if execute_corrected_index:
                outputs[-1].update(executed_bytes=len(executed), executed_sha256=digest(executed))
            if admission is not None:
                outputs[-1].update(packed_loads=len(original["packed_loads"]), direct_calls=len(original["calls"]))
        cases[mode] = dict(source_rva=rvas[mode], source_bytes=sizes[mode], result_used_after_loop=live,
                           block_and_edge_profiles=profiles, outputs=outputs)
        if admission is not None:
            code = image.get_data(rvas[mode], sizes[mode])
            cases[mode].update(selected=list(selection.blocks),
                               filter_returns=[(b, verdict.returns) for b, verdict in filters.items()],
                               lowered=probe.lowered_heads,
                               source_sha256_without_call_displacements=digest(without_call_displacements(code, rvas[mode], cs)))
    # The native instruction hooks hold reference cycles. Release the large emulated machines between images.
    del probe, mapper, writer, emitter
    gc.collect()
    return dict(source_pe_sha256=digest(binary), read_base=base, bound=bound,
                allocation=allocation, cases=cases,
                **check_hardware(directory, memory, entries, arithmetic_loads=helper_loads, observed_vector=observed_vector,
                                 lane_result=lane_result, float_inputs=float_inputs, array_results=array_results,
                                 preserved_vectors=preserved_vectors, packed_exit_lanes=packed_exit_lanes))


def audit(dll, work, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    require_avx_host()
    assert {"fma", "avx2"} <= set(Path("/proc/cpuinfo").read_text().split())
    vendor = pefile.PE(data=data, fast_load=True)
    names = subprocess.check_output([tool, "--registers"], text=True).splitlines()
    registers = {name: int(index) for index, name in (line.split() for line in names)}
    variants, totals = [], Counter()
    for base, bound in product(("rsi", "r13"), ("r10", "r11")):
        directory = work / f"{base}-{bound}"
        directory.mkdir()
        v = programs(vendor, directory, tool, base, bound, registers)
        variants.append(v)
        outputs = [out for case in v["cases"].values() for out in case["outputs"]]
        totals.update(source_functions=len(v["cases"]), placements=len(outputs), matched_bytes=sum(x["matched_bytes"] for x in outputs),
                      matched_blocks=sum(len(c["block_and_edge_profiles"]) for c in v["cases"].values()),
                      hardware_calls=v["hardware_calls"], final_eight_lane_loads=sum(v["final_eight_lane_loads"].values()))
    assert len({v["source_pe_sha256"] for v in variants}) == len(variants)
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), variants=variants)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
