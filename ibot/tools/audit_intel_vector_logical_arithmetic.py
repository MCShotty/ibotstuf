"""Compare mixed bitwise and numeric operations in a widened Windows float loop, including raw lane bits."""

import argparse
from collections import Counter
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from ibot.reference.vector_immediates import REGISTER
from .audit_intel_compiled_read_reconstruction import programs
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_float_arithmetic import arithmetic_inputs, arithmetic_target
from .audit_intel_vector_read_allocation import SourceAllocatedProbe
from .audit_intel_vector_register_discovery import program
from .llvm19_mc import build_encoder


LOGICAL = {"VPANDYrr", "VPORYrr", "VXORPSYrr"}
CASES = {
    "xor_doubled": (("vaddss %xmm0, %xmm0, %xmm1", "vxorps %xmm0, %xmm1, %xmm2"), 2),
    "and_squared": (("vmulss %xmm0, %xmm0, %xmm1", "vandps %xmm0, %xmm1, %xmm2"), 2),
    "or_squared": (("vmulss %xmm0, %xmm0, %xmm1", "vorps %xmm0, %xmm1, %xmm2"), 2),
    "clear": (("vxorps %xmm0, %xmm0, %xmm2",), 2),
    "xor_scaled": (("vmulss 4(%rsi), %xmm0, %xmm1", "vxorps %xmm0, %xmm1, %xmm2"), 2),
    "sign_mask": (("vmulss 260(%rsi), %xmm0, %xmm1", "vxorps %xmm0, %xmm1, %xmm2"), 2),
    "coefficient_mask": (("vmulss 8(%rsi), %xmm0, %xmm1", "vaddss %xmm0, %xmm0, %xmm2",
                          "vandps %xmm1, %xmm2, %xmm3", "vxorps %xmm0, %xmm1, %xmm4",
                          "vorps %xmm3, %xmm4, %xmm5"), 5),
}


def bits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def from_bits(word):
    return struct.unpack("<f", struct.pack("<I", word))[0]


def signed_inputs(alignment):
    return [-x if (i + alignment // 4) % 3 == 1 else x for i, x in enumerate(arithmetic_inputs(alignment))]


def expected_words(name, xs):
    if name == "xor_doubled":
        return [bits(x) ^ bits(x + x) for x in xs]
    if name == "and_squared":
        return [bits(x) & bits(x * x) for x in xs]
    if name == "or_squared":
        return [bits(x) | bits(x * x) for x in xs]
    if name == "clear":
        return [0] * len(xs)
    if name == "xor_scaled":
        return [bits(x) ^ bits(x * xs[1]) for x in xs]
    if name == "sign_mask":
        assert xs[65] == -1.0
        return [0x80000000] * len(xs)
    assert name == "coefficient_mask"
    products = [bits(x * xs[2]) for x in xs]
    return [(p & bits(x + x)) | (bits(x) ^ p) for x, p in zip(xs, products, strict=True)]


class LogicalProbe(SourceAllocatedProbe):
    def plan_report(self):
        layout = self.pointer_vector(self.function + 0x410)
        operations = []
        for row in self.read_block_code(layout[-1]):
            if row.opcode in LOGICAL:
                assert len(row.operands) == 3 and all(k == REGISTER for k, _ in row.operands)
                operands = [self.names[r] for _, r in row.operands]
                assert all(r.startswith("YMM") for r in operands)
                operations.append([row.opcode, operands])
        return dict(**super().plan_report(), allocated_logical_operations=operations)


def compare(name, ops, dest, vendor, work, tool, regs, factory, admit):
    base, bound, pressure = ("r13", "r11", 8) if name == "coefficient_mask" else ("rsi", "r10", 0)
    scratch = ("r10d", "r10b") if pressure else ("r11d", "r11b")
    source = program(base, pressure, bound=bound, scratch=scratch)
    load, store = "    vmovss (%rsi,%rax,4), %xmm0", "    vmovss %xmm0, 8(%r15)"
    assert source.count(load) == source.count(store) == 1
    source = source.replace(load, "\n".join([load, *("    " + op for op in ops)])).replace(store, f"    vmovss %xmm{dest}, 8(%r15)")

    def oracle(xs, fmaf):
        return [from_bits(word) for word in expected_words(name, xs)]

    def inputs(alignment):
        xs = signed_inputs(alignment)
        return [*xs, -1.0] if name == "sign_mask" else xs

    result = programs(vendor, work, tool, base, bound, regs, source_text=source, admission=admit,
                      packed_probe=factory, observed_vector=dest, array_results=oracle, float_inputs=inputs)
    read, keep = (result["cases"][mode] for mode in ("count_reads", "keep_last_read"))
    assert read["lowered"] and not read["result_used_after_loop"]
    assert not keep["lowered"] and keep["result_used_after_loop"]
    assert sum(result["final_eight_lane_loads"].values()) == 56
    mapping = {"vandps": "VPANDYrr", "vorps": "VPORYrr", "vxorps": "VXORPSYrr"}
    operations = result["allocation"]["allocated_logical_operations"]
    assert [op for op, _ in operations] == [mapping[m] for line in ops if (m := line.split()[0]) in mapping]
    counts, examples, distinct = Counter(), [], set()
    for alignment in result["alignments_mod_32"]:
        xs = inputs(alignment)
        words = expected_words(name, xs)[:65]
        distinct.update(words)
        counts.update(inputs=len(words), negative_inputs=sum(x < 0 for x in xs[:65]))
        counts.update(negative_outputs=sum(w >> 31 for w in words), positive_zeros=words.count(0), negative_zeros=words.count(0x80000000),
                      subnormal_outputs=sum(0 < (w & 0x7FFFFFFF) < 0x00800000 for w in words))
        examples.append(dict(alignment=alignment, input_word=f"{bits(xs[0]):08x}", expected_word=f"{words[0]:08x}"))
    counts["distinct_outputs"] = len(distinct)
    if name == "xor_scaled":
        assert counts["subnormal_outputs"] > 0
    if name == "clear":
        assert counts["positive_zeros"] == counts["inputs"]
    if name == "sign_mask":
        assert counts["negative_zeros"] == counts["inputs"]
    result.update(observed_result=f"YMM{dest}", input_word_counts=dict(counts), examples=examples)
    return result


def audit(dll, directory, tool):
    vendor, regs, factory, admit = arithmetic_target(dll, tool, LogicalProbe)
    cases, totals = {}, Counter()
    for name, (ops, dest) in CASES.items():
        work = directory / name
        work.mkdir()
        result = compare(name, ops, dest, vendor, work, tool, regs, factory, admit)
        allocation = result["allocation"]
        outputs = [o for caller in result["cases"].values() for o in caller["outputs"]]
        totals.update(images=1, callers=2, widened=1, logical_operations=len(allocation["allocated_logical_operations"]),
                      placements=len(outputs), matched_bytes=sum(o["matched_bytes"] for o in outputs), hardware_calls=result["hardware_calls"],
                      live_intervals=allocation["live_intervals"], eight_lane_results=sum(result["final_eight_lane_loads"].values()))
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
