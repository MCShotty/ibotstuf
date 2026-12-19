"""Follow decoded scalar arithmetic into Intel's packed loops and check the computed values on hardware."""

import argparse
from collections import Counter
import ctypes
from functools import partial
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile

from ibot.reference.vector_lift_operands import llvm_lift_tables
from .audit_intel_compiled_read_reconstruction import programs
from .audit_intel_compiled_vectorizer_admission import SOURCE, digest
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_callee_screen import assembly, modify_helper
from .audit_intel_vector_read_allocation import SourceAllocatedProbe
from .audit_intel_vector_register_discovery import program
from .audit_intel_vector_sibling_callee_emission import sibling_decisions
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder, instruction_flags, register_aliases


ADD = ("vaddss %xmm0, %xmm0, %xmm1",)
CHAIN = (*ADD, "vmulss %xmm0, %xmm1, %xmm2", "vsubss %xmm0, %xmm2, %xmm3")
FUSED = (*CHAIN, "vmovaps %xmm3, %xmm4", "vfmadd231ss %xmm1, %xmm0, %xmm4",
         "vfmadd213ss %xmm0, %xmm1, %xmm4", "vdivss %xmm0, %xmm4, %xmm5")


def twice(x, fmaf):
    return ctypes.c_float(x + x).value


def polynomial(x, fmaf):
    product = ctypes.c_float(twice(x, fmaf) * x).value
    return ctypes.c_float(product - x).value


def quotient(x, fmaf):
    doubled = twice(x, fmaf)
    accumulator = fmaf(doubled, x, polynomial(x, fmaf))
    numerator = fmaf(accumulator, doubled, x)
    return ctypes.c_float(numerator / x).value


def arithmetic_inputs(alignment):
    # Vary exponent and mantissa over [0.25, 1) using exact binary32 bit patterns.
    values = []
    for i in range(65):
        offset = (i + 67 * alignment + 1) * 0x13579B % 0x1000000
        values.append(struct.unpack("<f", struct.pack("<I", 0x3E800000 + offset))[0])
    return values


def rounding_witnesses():
    fmaf = ctypes.CDLL("libm.so.6").fmaf
    fmaf.argtypes, fmaf.restype = (ctypes.c_float,) * 3, ctypes.c_float
    witnesses, example = 0, None
    for alignment in (0, 4, 12, 28):
        for x in arithmetic_inputs(alignment):
            doubled = twice(x, fmaf)
            product = ctypes.c_float(doubled * x).value
            separate = ctypes.c_float(product + polynomial(x, fmaf)).value
            numerator = ctypes.c_float(ctypes.c_float(separate * doubled).value + x).value
            unfused = ctypes.c_float(numerator / x).value
            fused = quotient(x, fmaf)
            if fused != unfused:
                witnesses += 1
                if example is None:
                    example = {k: struct.pack(">f", v).hex() for k, v in (("input", x), ("fused", fused), ("separate", unfused))}
    assert example is not None
    return dict(input_positions=260, different_final_results=witnesses, example_binary32_hex=example)


class ArithmeticProbe(SourceAllocatedProbe):
    def plan_report(self):
        packed = self.plan.function.blocks[-1]
        operations = [dict(opcode=row.opcode, registers=[self.names[r] for _, r in row.operands]) for row in packed.code[1:-4]]
        return dict(**super().plan_report(), packed_arithmetic=operations)


def arithmetic_target(dll, tool, probe_class):
    raw = dll.read_bytes()
    if digest(raw) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    require_avx_host()
    assert {"avx2", "fma"} <= set(Path("/proc/cpuinfo").read_text().split())
    vendor = pefile.PE(data=raw, fast_load=True)
    tables, flags = llvm_lift_tables(tool), instruction_flags(tool)
    opcodes = {name: i for i, name in enumerate(flags)}
    regs = {name: int(n) for n, name in (line.split() for line in subprocess.check_output([tool, "--registers"], text=True).splitlines())}
    roots = {name: tables[0][r] for name, r in regs.items()}
    factory = partial(probe_class, tables=tables, catalog=register_aliases(tool))

    def admit(*args):
        return sibling_decisions(tables, roots, opcodes, flags, *args)[1:]

    return vendor, regs, factory, admit


def audit(dll, directory, tool):
    vendor, regs, factory, admit = arithmetic_target(dll, tool, ArithmeticProbe)
    variants = (("double", ADD, 1, twice, "rsi", "r10", 0, True),
                ("polynomial", CHAIN, 3, polynomial, "rsi", "r10", 0, True),
                ("fused_quotient", FUSED, 5, quotient, "rsi", "r10", 0, True),
                ("fused_eight_live", FUSED, 5, quotient, "r13", "r11", 8, True),
                ("fused_ineligible_helper", FUSED, 5, quotient, "r13", "r11", 8, False))
    counts, results = Counter(), {}
    for name, instructions, dest, oracle, base, bound, pressure, eligible in variants:
        work = directory / name
        work.mkdir()
        source = program(base, pressure, bound=bound, scratch=("r10d", "r10b") if bound == "r11" else ("r11d", "r11b"))
        anchor = "    vmovss (%rsi,%rax,4), %xmm0"
        store = "    vmovss %xmm0, 8(%r15)"
        assert source.count(anchor) == source.count(store) == 1
        source = source.replace(anchor, "\n".join([anchor, *("    " + op for op in instructions)]))
        source = source.replace(store, store.replace("%xmm0", f"%xmm{dest}"))
        kernel = work / SOURCE.name
        kernel.write_text(SOURCE.read_text())
        if not eligible:
            modify_helper(kernel, 8, assembly("movl (%%rbx), %%r10d"))
        result = programs(vendor, work, tool, base, bound, regs, source_text=source, kernel_source=kernel, admission=admit,
                          packed_probe=factory, observed_vector=dest, lane_result=oracle, float_inputs=arithmetic_inputs)
        assert bool(result["allocation"]) == eligible
        read, keep = (result["cases"][c] for c in ("count_reads", "keep_last_read"))
        assert not read["result_used_after_loop"] and keep["result_used_after_loop"]
        assert bool(read["lowered"]) == eligible and not keep["lowered"]
        assert sum(result["final_eight_lane_loads"].values()) == (56 if eligible else 0)
        if eligible:
            assert len(result["allocation"]["packed_arithmetic"]) == len(instructions)
            counts.update(packed_arithmetic_rows=len(instructions), intervals=result["allocation"]["live_intervals"])
        counts.update(images=1, callers=2, widened=eligible, hardware_calls=result["hardware_calls"],
                      eight_lane_results=sum(result["final_eight_lane_loads"].values()))
        for case in (read, keep):
            counts.update(placements=len(case["outputs"]), matched_bytes=sum(o["matched_bytes"] for o in case["outputs"]))
        result["observed_result"] = f"YMM{dest}"
        results[name] = result
    for mode in ("count_reads", "keep_last_read"):
        assert (results["fused_eight_live"]["cases"][mode]["source_sha256_without_call_displacements"] ==
                results["fused_ineligible_helper"]["cases"][mode]["source_sha256_without_call_displacements"])
    return dict(sha256=REFERENCE_SHA256, totals=dict(counts), rounding=rounding_witnesses(), cases=results)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
