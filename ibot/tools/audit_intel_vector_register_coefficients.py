"""Compare once-per-region broadcasts of loop-invariant SIMD inputs in compiled Windows float kernels."""

import argparse
from collections import Counter
from ctypes import c_float
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from .audit_intel_compiled_read_reconstruction import programs
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_float_arithmetic import arithmetic_target
from .audit_intel_vector_logical_arithmetic import signed_inputs
from .audit_intel_vector_read_allocation import SourceAllocatedProbe
from .audit_intel_vector_register_discovery import program
from .audit_intel_vectorizer_integer_builders import install_methods
from .llvm19_mc import build_encoder


SCALE = "vmulss %xmm5, %xmm0, %xmm1"
LOAD = "vmovss 4(%rsi), %xmm5"
SPLAT = "vbroadcastss 4(%rsi), %ymm5"
CASES = {
    "scalar": ((LOAD,), (SCALE,), 1),
    "repeat": ((LOAD,), (SCALE, "vaddss %xmm5, %xmm1, %xmm2"), 2),
    "two_registers": (("vmovss 8(%rsi), %xmm4", LOAD), (SCALE, "vaddss %xmm4, %xmm1, %xmm1", "vmulss %xmm5, %xmm1, %xmm2"), 2),
    "already_broadcast": ((SPLAT,), (SCALE,), 1),
    "packed_lanes": (("vmovups (%rsi), %ymm5",), (SCALE,), 1),
    "redefined": ((SPLAT, "vmovss 8(%rsi), %xmm5"), (SCALE,), 1),
    "mixed_memory": ((LOAD,), (SCALE, "vaddss (%rsi), %xmm1, %xmm1", "vmulss %xmm5, %xmm1, %xmm2"), 2),
    "preceding_loop": ((LOAD,), (SCALE,), 1),
}


def expected(name, xs):
    weight = xs[{"redefined": 2, "packed_lanes": 0}.get(name, 1)]
    products = [c_float(x * weight).value for x in xs]
    if name == "repeat":
        return [c_float(p + weight).value for p in products]
    if name in ("two_registers", "mixed_memory"):
        bias = xs[2] if name == "two_registers" else xs[0]
        return [c_float(c_float(p + bias).value * weight).value for p in products]
    return products


class CoefficientProbe(SourceAllocatedProbe):
    def __init__(self, vendor, *args, **kwargs):
        super().__init__(vendor, *args, **kwargs)
        install_methods(self, vendor)

    def plan_report(self):
        layout = self.pointer_vector(self.function + 0x410)
        setup, body = (self.read_block_code(b) for b in layout[-2:])
        hoisted = [[self.names[r] for _, r in row.operands] for row in setup if row.opcode == "VBROADCASTSSYrr"]
        assert not any(row.opcode == "VBROADCASTSSYrr" for row in body)
        accesses = [row.opcode for row in body if row.opcode == "VBROADCASTSSYrm"]
        return dict(**super().plan_report(), setup_register_broadcasts=hoisted, body_memory_broadcasts=len(accesses))


def compare(name, vendor, work, tool, regs, factory, admit):
    loads, ops, dest = CASES[name]
    base, bound, pressure = ("r13", "r11", 8) if name == "mixed_memory" else ("rsi", "r10", 0)
    source = program(base, pressure, bound=bound, scratch=("r10d", "r10b") if pressure else ("r11d", "r11b"))
    site = "    addq $4, %rbx" if name == "preceding_loop" else f"    movq %r14, %{bound}"
    load, store = "    vmovss (%rsi,%rax,4), %xmm0", "    vmovss %xmm0, 8(%r15)"
    assert all(source.count(line) == 1 for line in (site, load, store))
    source = source.replace(site, "\n".join([*("    " + op for op in loads), site]))
    source = source.replace(load, "\n".join([load, *("    " + op for op in ops)])).replace(store, f"    vmovss %xmm{dest}, 8(%r15)")
    result = programs(vendor, work, tool, base, bound, regs, source_text=source, admission=admit,
                      packed_probe=factory, observed_vector=dest, array_results=lambda xs, _: expected(name, xs), float_inputs=signed_inputs)
    a = result["allocation"]
    read, keep = (result["cases"][mode] for mode in ("count_reads", "keep_last_read"))
    assert read["lowered"] and not keep["lowered"] and keep["result_used_after_loop"]
    first_source = "YMM5" if name in ("already_broadcast", "packed_lanes") else "XMM5"
    broadcasts = [["YMM5", first_source]]
    if name == "two_registers":
        broadcasts.append(["YMM4", "XMM4"])
    assert a["setup_register_broadcasts"] == broadcasts and a["body_memory_broadcasts"] == int(name == "mixed_memory")
    assert sum(result["final_eight_lane_loads"].values()) == 56
    if name == "packed_lanes":
        for alignment in result["alignments_mod_32"]:
            xs = signed_inputs(alignment)
            assert len(set(xs[:8])) == 8
            words = expected(name, xs)
            assert all(words[8 + lane] != c_float(xs[lane] * xs[8 + lane]).value for lane in range(1, 8))
    return result


def audit(dll, directory, tool):
    vendor, regs, factory, admit = arithmetic_target(dll, tool, CoefficientProbe)
    cases, totals = {}, Counter()
    for name in CASES:
        work = directory / name
        work.mkdir()
        result = compare(name, vendor, work, tool, regs, factory, admit)
        a = result["allocation"]
        outputs = [o for caller in result["cases"].values() for o in caller["outputs"]]
        totals.update(images=1, callers=2, widened=1, setup_register_broadcasts=len(a["setup_register_broadcasts"]),
                      body_memory_broadcasts=a["body_memory_broadcasts"], live_intervals=a["live_intervals"],
                      placements=len(outputs), matched_bytes=sum(o["matched_bytes"] for o in outputs), hardware_calls=result["hardware_calls"],
                      eight_lane_results=sum(result["final_eight_lane_loads"].values()))
        cases[name] = result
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
