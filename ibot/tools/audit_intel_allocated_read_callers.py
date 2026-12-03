"""Compare complete read-loop callers using modeled register choices under increasing pressure."""

import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_R8

from ibot.reference.vector_read_loop import ReadLoopAllocation, lower_float_read
from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_compiled_read_reconstruction import compare_profiles, place, read_result_used, source_function
from .audit_intel_compiled_sibling_loads import MODES, PE_BASE, check_hardware
from .audit_intel_compiled_vectorizer_admission import decode_graph, digest
from .audit_intel_indexed_vectorizer_filter import link
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_register_coloring import LIVE, RETURN_TO_LOWERING, RegisterColoringProbe, pressure_source, vector_bounds
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_instruction_lift import WIDTHS
from .audit_intel_vectorizer_writer_layout import check_layout, measure_blocks
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder


SAVE_BUILDER = 0x851BD0


class ReadLoopBindings:
    def alias_at_width(self, register, width_bytes):
        root = self.roots[register]
        match, = (i for i, r in enumerate(self.roots) if r == root and self.get(WIDTHS + i, "B") == (width_bytes,))
        return match

    def bindings(self, scalar_result):
        records = self.allocation_report["roles"]
        roles = {k: self.register_ids[name] for k, (_, name) in records.items()}
        arithmetic = tuple(self.alias_at_width(roles[k], 4) if v & 3 == 0 else roles[k]
                           for k, (v, _) in records.items() if k.startswith("arithmetic_"))
        return ReadLoopAllocation(rounded64=roles["rounded"], rounded32=self.alias_at_width(roles["rounded"], 4),
                                  resume_index=roles["resume_index"], packed_count32=self.alias_at_width(roles["packed_count"], 4),
                                  packed_index=roles["packed_index"], packed_result=self.alias_at_width(scalar_result, 32),
                                  saved=self.saved, divisor=roles["divisor"], remainder=roles["remainder"],
                                  broadcast_registers=tuple(r for name, r in roles.items() if name.startswith("broadcast_")),
                                  arithmetic_registers=arithmetic)


class AllocatedReadProbe(ReadLoopBindings, RegisterColoringProbe):
    def __init__(self, vendor):
        super().__init__(vendor)
        self.machine.hook_add(UC_HOOK_CODE, self.selected, begin=RETURN_TO_LOWERING, end=RETURN_TO_LOWERING)
        self.machine.hook_add(UC_HOOK_CODE, self.save_plan, begin=SAVE_BUILDER, end=SAVE_BUILDER)

    def selected(self, machine, pc, size, data):
        self.allocation_report = self.verify()

    def save_plan(self, machine, pc, size, data):
        # The original liveness stage hands this vector to the push/pop builder.
        plan = machine.reg_read(UC_X86_REG_R8)
        self.saved = tuple(self.get(i, "Q")[0] for i in vector_bounds(self, plan, 8))


def compare(work, base, pressure, vendor, decoder, cs, emitter, writer, tool, *, probe_class=AllocatedReadProbe,
            instruction_limit=9_000_000, extra_evidence=None, source_text=None, packed_count_check=None):
    source = work / "read.S"
    source.write_text(pressure_source(base, LIVE[:pressure]) if source_text is None else source_text)
    raw, image, rvas, sizes = link(work, source=source, modes=MODES)
    caller, helper = (decode_graph(tool, decoder, cs, image, rvas[name], sizes[name]) for name in ("count_reads", "twice"))
    header, = (i for i, block in enumerate(caller.blocks) if i in caller.predecessors[i]
               and not any(row.instruction.opcode == "CALL64pcrel32" for row in block))
    preheader, = (p for p in caller.predecessors[header] if p != header)
    assert not read_result_used(cs, image, caller, header)
    probe = probe_class(vendor)
    initialize_terminal_trap(probe, vendor)
    probe.run_linked(caller, helper, rvas, "count_reads", instruction_limit=instruction_limit)
    original_graph = source_function(caller, rvas["twice"])
    scalar_result = caller.blocks[header][0].instruction.operands[0][1]
    allocation = probe.bindings(scalar_result)
    modeled = lower_float_read(original_graph, preheader, header, probe.register_ids, allocation, replay_original_saves=True)
    profiles = compare_profiles(probe, modeled)
    layout = check_layout(writer, cs, measure_blocks(probe, emitter), False, 1, True)
    mapped = image.get_memory_mapped_image()
    upper = (PE_BASE + len(mapped) + 0xFFF) & -0x1000
    memory = bytearray(upper + 0x2000)
    memory[PE_BASE:PE_BASE + len(mapped)] = mapped
    entries = {"count_reads_source": (PE_BASE + rvas["count_reads"], False)}
    outputs = []
    for direction, entry in (("below", 0x1000), ("above", upper)):
        rebuilt = place(modeled, entry, rvas["twice"], tool)
        original = probe.emit(emitter, cs, entry, PE_BASE + rvas["twice"], layout)
        expected = bytes.fromhex(original["code"])
        if rebuilt != expected:
            at = next((n for n, (a, b) in enumerate(zip(rebuilt, expected)) if a != b), min(len(rebuilt), len(expected)))
            raise AssertionError(f"{base}/{pressure} at {entry:#x}, first difference {at:#x}: "
                                 f"{rebuilt[at:at+12].hex()} versus {expected[at:at+12].hex()}")
        assert len(rebuilt) < 0x1000
        memory[entry:entry + len(rebuilt)] = expected if direction == "below" else rebuilt
        entries["count_reads_" + direction] = entry, True
        outputs.append(dict(entry=entry, bytes=len(rebuilt), sha256=digest(rebuilt)))
    saved_names = [probe.names[i] for i in allocation.saved]
    assert saved_names == [n for op, site, n in probe.stack_ops if op == "save" and site == 0x85240F]
    return dict(source_pe_sha256=digest(raw), base=base, registers_read_after_loop=LIVE[:pressure],
                roles=probe.allocation_report["roles"], saved=saved_names, outputs=outputs, profile_blocks=len(profiles),
                **check_hardware(work, memory, entries, packed_count_check=packed_count_check),
                **(extra_evidence(probe) if extra_evidence else {}))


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
    for base, pressure in [("rsi", n) for n in range(13)] + [("r13", 0)]:
        work = directory / f"{base}-{pressure}"
        work.mkdir()
        result = compare(work, base, pressure, vendor, decoder, cs, emitter, writer, tool)
        variants.append(result)
        totals.update(placements=len(result["outputs"]), matched_bytes=sum(o["bytes"] for o in result["outputs"]),
                      matched_blocks=result["profile_blocks"], hardware_calls=result["hardware_calls"],
                      final_eight_lane_loads=sum(result["final_eight_lane_loads"].values()),
                      separate_remainder_and_resume=int(result["roles"]["remainder"][1] != result["roles"]["resume_index"][1]))
    assert len({c["source_pe_sha256"] for c in variants}) == len(variants)
    return dict(sha256=REFERENCE_SHA256, linked_pes=len(variants), totals=dict(totals), variants=variants)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
