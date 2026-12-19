"""Compare register ordering and executed Windows callers as a packed loop grows past the native sort cutoffs."""

import argparse
from collections import Counter
from ctypes import c_float
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from .audit_intel_compiled_read_reconstruction import programs
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_float_arithmetic import arithmetic_inputs, arithmetic_target
from .audit_intel_vector_read_allocation import SourceAllocatedProbe
from .audit_intel_vector_register_discovery import program
from .audit_intel_vector_register_order import SortTrace
from .llvm19_mc import build_encoder


class BroadcastProbe(SourceAllocatedProbe):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.sort_trace = SortTrace(self)

    def plan_report(self):
        vectors = self.groups[1]
        assert tuple(vectors) == self.plan.broadcasts
        assigned = [self.names[self.choices[v].physical] for v in vectors]
        assert assigned[0] == "ZMM1" and set(assigned[1:]) == {"ZMM2"}
        return dict(super().plan_report(), group_sizes=list(map(len, self.groups)), register_uses=dict(Counter(assigned)),
                    **self.sort_trace.report())


def chain(length):
    source = program("rsi", 0)
    load = "    vmovss (%rsi,%rax,4), %xmm0"
    store = "    vmovss %xmm0, 8(%r15)"
    assert source.count(load) == source.count(store) == 1
    instructions = []
    for i in range(length):
        opcode = "vmulss" if i % 8 == 7 else "vaddss"
        accumulator = 0 if i == 0 else 1
        instructions.append(f"    {opcode} {4 * (i % 5)}(%rsi), %xmm{accumulator}, %xmm1")
    source = source.replace(load, "\n".join([load, *instructions])).replace(store, "    vmovss %xmm1, 8(%r15)")

    def results(xs, fmaf):
        values = list(xs)
        for i in range(length):
            coefficient = xs[i % 5]
            if i % 8 == 7:
                values = [c_float(x * coefficient).value for x in values]
            else:
                values = [c_float(x + coefficient).value for x in values]
        return values

    return source, results


def compare(length, vendor, work, tool, regs, factory, admit):
    source, oracle = chain(length)
    result = programs(vendor, work, tool, "rsi", "r10", regs, source_text=source, admission=admit,
                      packed_probe=factory, observed_vector=1, array_results=oracle, float_inputs=arithmetic_inputs,
                      instruction_limit=120_000_000)
    allocation = result["allocation"]
    assert allocation["group_sizes"] == [6, length]
    assert len(allocation["roles"]) == 6 + length
    assert (length in allocation["partition_sizes"]) == (length > 32)
    assert result["cases"]["count_reads"]["lowered"] and not result["cases"]["keep_last_read"]["lowered"]
    for alignment in result["alignments_mod_32"]:
        expected = oracle(arithmetic_inputs(alignment), None)
        assert all(len(set(expected[end - 8:end])) == 8 for end in range(16, 65, 8))
    assert sum(result["final_eight_lane_loads"].values()) == 56
    del allocation["roles"]
    return result


def audit(dll, directory, tool):
    vendor, regs, factory, admit = arithmetic_target(dll, tool, BroadcastProbe)
    cases, totals = {}, Counter()
    for length in (32, 33, 41, 42, 65):
        work = directory / str(length)
        work.mkdir()
        result = compare(length, vendor, work, tool, regs, factory, admit)
        allocation = result["allocation"]
        outputs = [o for caller in result["cases"].values() for o in caller["outputs"]]
        totals.update(images=1, callers=2, widened=1, broadcasts=length, live_intervals=allocation["live_intervals"],
                      partitions=len(allocation["partition_sizes"]), nine_element_pivots=allocation["nine_element_pivots"],
                      placements=len(outputs), matched_bytes=sum(o["matched_bytes"] for o in outputs),
                      hardware_calls=result["hardware_calls"], eight_lane_results=sum(result["final_eight_lane_loads"].values()))
        cases[str(length)] = result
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
