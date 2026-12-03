"""Compare exact Intel restores and source-correct index restores on separately linked read loops."""

import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
from unicorn import x86_const as reg

from ibot.reference.vector_read_loop import lower_float_read
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_compiled_read_reconstruction import compare_profiles, place, source_function
from .audit_intel_compiled_sibling_loads import MODES, PE_BASE, check_hardware
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_register_discovery import program
from .audit_intel_vector_register_intervals import IntervalProbe
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_writer_layout import check_layout, measure_blocks
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder


def index_source(base, index, early_read):
    source = program(base, 0, prefix=(f"testq %{index}, %{index}",) if early_read else ())
    if index == "rax":
        return source
    head, rest = source.split("    xorq %rax, %rax\n.Lread")
    loop, tail = rest.split("    movq %rax, (%r15)")
    return (head + f"    xorq %{index}, %{index}\n.Lread" + loop.replace("%rax", "%" + index)
            + f"    movq %{index}, %rax\n    movq %rax, (%r15)" + tail)


def trace_indices(cs, code, index, stale):
    """Run the x86 index, stack and branch instructions and observe both read addresses."""
    entry = 0x1000
    ins = list(cs.disasm(code, entry))
    guard, = (i for i, row in enumerate(ins) if row.mnemonic == "cmp" and row.operands[1].type == capstone.x86.X86_OP_IMM
              and row.operands[1].imm == 8)
    scalar, = (row for row in ins if row.mnemonic == "vmovss" and row.operands[1].mem.scale == 4)
    packed, = (row for row in ins if row.mnemonic == "vmovdqu")
    store, = (row for row in ins if row.mnemonic == "mov" and row.op_str == "qword ptr [r15], rax")
    first = ins[guard - 1]
    assert first.mnemonic == "xor" and first.op_str == f"{index}, {index}"
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    stack, source = 0x700000, 0x400000
    machine.mem_map(entry, 0x1000)
    machine.mem_write(entry, code)
    machine.mem_map(stack - 0x1000, 0x2000)
    reads = {4: [], 32: []}

    def register(row, ident):
        return getattr(reg, "UC_X86_REG_" + row.reg_name(ident).upper())

    def observe(vm, pc, size, row):
        memory = row.operands[1]
        assert memory.mem.scale == 4 and memory.mem.disp == 0 and vm.reg_read(register(row, memory.mem.base)) == source
        reads[memory.size].append(vm.reg_read(register(row, memory.mem.index)))
        # Neither loaded value controls this loop. The separate host execution checks its actual SIMD result.
        vm.reg_write(reg.UC_X86_REG_RIP, pc + row.size)

    for load in (scalar, packed):
        machine.hook_add(UC_HOOK_CODE, observe, load, begin=load.address, end=load.address)
    initial = machine.context_save()
    scalar_reads = 0
    witness = None
    for count in range(1, 66):
        for values in reads.values():
            values.clear()
        machine.context_restore(initial)
        machine.reg_write(reg.UC_X86_REG_RSP, stack)
        machine.reg_write(register(scalar, scalar.operands[1].mem.base), source)
        machine.reg_write(register(ins[guard], ins[guard].operands[0].reg), count)
        machine.emu_start(first.address, store.address, count=10_000)
        assert machine.reg_read(reg.UC_X86_REG_RIP) == store.address and machine.reg_read(reg.UC_X86_REG_RSP) == stack
        rounded = count - count % 8 if count > 8 else 0
        expected_index = 0 if stale and rounded == count else count
        assert machine.reg_read(reg.UC_X86_REG_RAX) == expected_index
        assert reads[32] == list(range(0, rounded, 8))
        resume = 0 if stale and rounded < count else rounded
        assert reads[4] == list(range(resume, count))
        scalar_reads += len(reads[4])
        if count == 17:
            witness = dict(packed_starts=list(reads[32]), scalar_indices=list(reads[4]))
    return dict(traces=65, scalar_reads=scalar_reads, length_17=witness)


def compare_case(work, vendor, tool, decoder, emitter, writer, cs, base, index, early_read):
    source = work / "reads.S"
    source.write_text(index_source(base, index, early_read))
    raw, image, rvas, sizes = link(work, source=source, modes=MODES)
    caller, helper = (decode_graph(tool, decoder, cs, image, rvas[n], sizes[n]) for n in ("count_reads", "twice"))
    p = IntervalProbe(vendor)
    initialize_terminal_trap(p, vendor)
    p.run_linked(caller, helper, rvas, "count_reads", instruction_limit=16_000_000)
    header, = caller.successors[p.source_member]
    result_register = caller.blocks[header][0].instruction.operands[0][1]
    binding = p.bindings(result_register)
    saved_index = p.register_ids[index.upper()] in binding.saved
    arguments = (source_function(caller, rvas["twice"]), p.source_member, header, p.register_ids, binding)
    native_graph = lower_float_read(*arguments, replay_original_saves=True)
    corrected_graph = lower_float_read(*arguments)
    assert compare_profiles(p, native_graph) == compare_profiles(p, corrected_graph)
    layout = check_layout(writer, cs, measure_blocks(p, emitter), False, 1, True)
    mapped = image.get_memory_mapped_image()
    upper = (PE_BASE + len(mapped) + 0xFFF) & -0x1000
    memory = bytearray(upper + 0x2000)
    memory[PE_BASE:PE_BASE + len(mapped)] = mapped
    corrected_memory = bytearray(memory)
    cases, placed, traces = {}, [], {}
    for direction, entry in (("below", 0x1000), ("above", upper)):
        original = bytes.fromhex(p.emit(emitter, cs, entry, PE_BASE + rvas["twice"], layout)["code"])
        assert original == place(native_graph, entry, rvas["twice"], tool)
        fixed = place(corrected_graph, entry, rvas["twice"], tool)
        assert (original != fixed) == saved_index and max(len(original), len(fixed)) < 0x1000
        for code, expected in ((original, 0), (fixed, 2 if saved_index else 0)):
            skips = [i for i in cs.disasm(code, entry) if i.mnemonic == "lea" and i.op_str == "rsp, [rsp + 8]"]
            assert len(skips) == expected
        memory[entry:entry + len(original)] = original
        corrected_memory[entry:entry + len(fixed)] = fixed
        cases["count_reads_" + direction] = (entry, True)
        placed.append(dict(entry=entry, intel_bytes=len(original), intel_sha256=digest(original),
                           corrected_bytes=len(fixed), corrected_sha256=digest(fixed)))
        if direction == "below":
            traces = dict(intel=trace_indices(cs, original, index, saved_index), corrected=trace_indices(cs, fixed, index, False))

    differences = Counter()

    def original_counts(entry, alignment, count, returned, stored):
        expected = 0 if saved_index and count > 8 and count % 8 == 0 else count
        assert (returned, stored) == (expected, expected)
        if returned != count:
            differences[count] += 1

    reference, corrected = work / "original", work / "corrected"
    reference.mkdir()
    corrected.mkdir()
    source_entry = {"count_reads_source": (PE_BASE + rvas["count_reads"], False)}
    intel_host = check_hardware(reference, memory, {**source_entry, **cases}, packed_count_check=original_counts)
    fixed_host = check_hardware(corrected, corrected_memory, cases)
    return dict(index=index.upper(), base=base, early_read=early_read, saved_index=saved_index, saved=[p.names[r] for r in binding.saved],
                source_pe_sha256=digest(raw), outputs=placed, traces=traces, native_source_differences=dict(sorted(differences.items())),
                intel_and_source_host=intel_host, corrected_host=fixed_host)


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
    variants, totals = [], Counter()
    for base, index, early in (("rsi", "rax", False), ("rsi", "rax", True), ("r13", "rax", True),
                               ("rsi", "rcx", True), ("rsi", "rdx", True), ("rsi", "r8", True)):
        work = directory / f"{base}-{index}-{int(early)}"
        work.mkdir()
        result = compare_case(work, vendor, tool, decoder, emitter, writer, cs, base, index, early)
        variants.append(result)
        totals.update(affected=int(result["saved_index"]), matched_intel_bytes=sum(o["intel_bytes"] for o in result["outputs"]),
                      changed_placements=sum(o["intel_sha256"] != o["corrected_sha256"] for o in result["outputs"]),
                      identical_placements=sum(o["intel_sha256"] == o["corrected_sha256"] for o in result["outputs"]),
                      original_wrong=sum(result["native_source_differences"].values()), original_and_source_calls=result["intel_and_source_host"]["hardware_calls"],
                      corrected_calls=result["corrected_host"]["hardware_calls"], load_traces=sum(t["traces"] for t in result["traces"].values()))
    assert {r["index"] for r in variants if r["saved_index"]} == {"RAX", "RCX", "RDX"}
    assert len({r["source_pe_sha256"] for r in variants}) == len(variants)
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
