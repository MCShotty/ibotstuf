"""Compare indexed and broadcast memory operands in independently compiled Windows float loops."""

import argparse
from collections import Counter
from ctypes import c_float
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from unicorn import UC_HOOK_CODE

from ibot.reference.vector_immediates import REGISTER
from .audit_intel_compiled_read_reconstruction import programs
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_float_arithmetic import arithmetic_inputs, arithmetic_target
from .audit_intel_vector_read_allocation import SourceAllocatedProbe
from .audit_intel_vector_register_discovery import program
from .llvm19_mc import build_encoder


def memory_inputs(alignment):
    values = arithmetic_inputs(alignment)
    # The displaced indexed multiply also reads the element immediately after the final input.
    return [*values, 0.6875]


def square(xs, fmaf):
    return [c_float(x * x).value for x in xs]


def adjacent(xs, fmaf):
    return [c_float(a * b).value for a, b in zip(xs, xs[1:])]


def scale(xs, fmaf):
    return [c_float(x * xs[0]).value for x in xs]


def clamp(xs, fmaf):
    return [max(min(x, xs[1]), xs[0]) for x in xs]


def weighted(xs, fmaf):
    outputs = []
    for x in xs:
        added = c_float(x + xs[1]).value
        accumulator = fmaf(x, xs[0], added)
        outputs.append(fmaf(accumulator, x, xs[2]))
    return outputs


def weighted_neighbors(xs, fmaf):
    products = adjacent(xs, fmaf)
    return [c_float(fmaf(x, xs[0], product) + xs[0]).value for x, product in zip(xs, products)]


class MemoryProbe(SourceAllocatedProbe):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.machine.hook_add(UC_HOOK_CODE, self.capture_tail_merges, begin=0x8304CF, end=0x8304CF)

    def capture_tail_merges(self, machine, pc, size, data):
        if self.source_merges is None or len(self.refreshes) != 4:
            return
        layout = self.pointer_vector(self.function + 0x410)
        abstract = self.read_tree(self.get(self.module, "Q")[0])[self.function]
        lifted = self.read_tree(self.get(abstract, "Q")[0])
        self.early_tail = [self.get(n + 0x110, "I")[0] for n in self.read_vector(lifted[layout[-3]] + 0x10)
                           if not self.get(n + 0x38, "Q")[0]]

    def plan_report(self):
        def describe(rows):
            operations = []
            for row in rows:
                operands = []
                for kind, value in row.operands:
                    if kind == REGISTER:
                        name = self.names[value] if value < len(self.names) else f"virtual{value}"
                        operands.append(name or "noreg")
                    else:
                        operands.append(value)
                operations.append([row.opcode, operands])
            return operations

        layout = self.pointer_vector(self.function + 0x410)
        body = layout[-1]
        stack_ops = [[op, hex(site), name] for op, site, name in self.stack_ops if name.startswith("YMM")]
        return dict(**super().plan_report(), virtual_operations=describe(self.plan.function.blocks[-1].code[1:-4]),
                    allocated_operations=describe(self.read_block_code(body)[1:-4]), vector_stack_operations=stack_ops,
                    tail_merges_before_body=self.early_tail, tail_merges_after_body=self.prediction.merges[self.plan.function.blocks[-3].label])


CASES = (
    ("indexed_square", ("vmulss (%rsi,%rax,4), %xmm0, %xmm1",), 1, square),
    ("indexed_neighbor", ("vmulss 4(%rsi,%rax,4), %xmm0, %xmm1",), 1, adjacent),
    ("constant_scale", ("vmulss (%rsi), %xmm0, %xmm1",), 1, scale),
    ("constant_clamp", ("vminss 4(%rsi), %xmm0, %xmm1", "vmaxss (%rsi), %xmm1, %xmm2"), 2, clamp),
    ("constant_fused", ("vaddss 4(%rsi), %xmm0, %xmm1", "vfmadd231ss (%rsi), %xmm0, %xmm1",
                        "vfmadd213ss 8(%rsi), %xmm0, %xmm1"), 1, weighted),
    ("weighted_neighbors", ("vmulss 4(%rsi,%rax,4), %xmm0, %xmm1", "vfmadd231ss (%rsi), %xmm0, %xmm1",
                            "vaddss (%rsi), %xmm1, %xmm2"), 2, weighted_neighbors),
    ("preserved_clamp", ("vminss 4(%rsi), %xmm0, %xmm1", "vmaxss (%rsi), %xmm1, %xmm2",
                         "vmovaps %xmm2, %xmm5"), 5, clamp),
)


def audit(dll, directory, tool):
    vendor, regs, factory, admit = arithmetic_target(dll, tool, MemoryProbe)
    totals, cases = Counter(), {}
    for name, instructions, dest, oracle in CASES:
        work = directory / name
        work.mkdir()
        if name == "weighted_neighbors":
            base, bound = "r13", "r11"
            source = program(base, 8, bound=bound, scratch=("r10d", "r10b"))
        else:
            base, bound = "rsi", "r10"
            prefix = ("vucomiss %xmm1, %xmm2",) if name == "preserved_clamp" else ()
            source = program(base, 0, prefix=prefix)
        load = "    vmovss (%rsi,%rax,4), %xmm0"
        store = "    vmovss %xmm0, 8(%r15)"
        assert source.count(load) == source.count(store) == 1
        source = source.replace(load, "\n".join((load, *("    " + op for op in instructions))))
        source = source.replace(store, f"    vmovss %xmm{dest}, 8(%r15)")
        result = programs(vendor, work, tool, base, bound, regs, source_text=source, admission=admit,
                          packed_probe=factory, observed_vector=dest, array_results=oracle, float_inputs=memory_inputs)
        widened, scalar = (result["cases"][mode] for mode in ("count_reads", "keep_last_read"))
        assert widened["lowered"] and not widened["result_used_after_loop"]
        assert not scalar["lowered"] and scalar["result_used_after_loop"]
        allocation = result["allocation"]
        packed = allocation["allocated_operations"]
        broadcasts = sum(opcode == "VBROADCASTSSYrm" for opcode, _ in packed)
        assert broadcasts == sum("(%rsi)" in inst for inst in instructions)
        assert sum(result["final_eight_lane_loads"].values()) == 56
        stack_ops = allocation["vector_stack_operations"]
        if name == "preserved_clamp":
            assert [name for act, site, name in stack_ops if act == "save" and site == "0x85240f"] == ["YMM1", "YMM2"]
            assert len(stack_ops) == 8
        else:
            assert not stack_ops
        totals.update(images=1, callers=2, widened=1, indexed_multiplies=sum(op == "VMULPSYrm" for op, _ in packed),
                      broadcasts=broadcasts, vector_stack_operations=len(stack_ops), intervals=allocation["live_intervals"], hardware_calls=result["hardware_calls"],
                      eight_lane_results=sum(result["final_eight_lane_loads"].values()))
        for caller in (widened, scalar):
            totals.update(placements=len(caller["outputs"]), matched_bytes=sum(o["matched_bytes"] for o in caller["outputs"]))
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
