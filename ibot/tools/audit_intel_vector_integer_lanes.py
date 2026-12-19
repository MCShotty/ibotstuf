"""Compare integer bit transfers, shifts, masks and shared immediates in fully compiled eight-lane Windows loops."""

import argparse
from collections import Counter
import json
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory

from .audit_intel_compiled_read_reconstruction import programs
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_float_arithmetic import arithmetic_target
from .audit_intel_vector_logical_arithmetic import bits, from_bits, signed_inputs
from .audit_intel_vector_read_allocation import SourceAllocatedProbe
from .audit_intel_vector_register_discovery import program
from .audit_intel_vectorizer_integer_builders import install_methods
from .llvm19_mc import build_encoder


MASK_AND_BIAS = ((("andl", 0x7FFFFFFF), ("addl", 7)), (0x7FFFFFFF, 7), lambda w: (w & 0x7FFFFFFF) + 7)
CASES = {
    "round_trip": ((), (), lambda w: w),
    "sign_bit": ((("shrl", 31),), (), lambda w: w >> 31),
    "shift_pair": ((("shrl", 5), ("shll", 4)), (), lambda w: (w >> 5) << 4),
    "absolute_bits": ((("andl", 0x7FFFFFFF),), (0x7FFFFFFF,), lambda w: w & 0x7FFFFFFF),
    "negative_addend": ((("addl", -3),), (0xFFFFFFFD,), lambda w: w - 3),
    "repeated_addend": ((("addl", 3), ("addl", 3)), (3,), lambda w: w + 6),
    "mask_and_bias": MASK_AND_BIAS,
    "live_integer": MASK_AND_BIAS,
    "absolute_plus_input": ((("andl", 0x7FFFFFFF),), (0x7FFFFFFF,), lambda w: bits(from_bits(w) + abs(from_bits(w)))),
}


class IntegerProbe(SourceAllocatedProbe):
    def __init__(self, vendor, *args, **kwargs):
        super().__init__(vendor, *args, **kwargs)
        install_methods(self, vendor)

    def plan_report(self):
        setup, body = (self.read_block_code(b) for b in self.pointer_vector(self.function + 0x410)[-2:])
        constants = []
        for i, row in enumerate(setup):
            if row.opcode == "VBROADCASTSSYrr":
                load, move = setup[i - 2:i]
                assert (load.opcode, move.opcode) == ("MOV32ri", "VMOVDI2PDIrr")
                assert load.operands[0] == move.operands[1] and move.operands[0] == row.operands[0] == row.operands[1]
                constants.append(dict(unsigned_word=load.operands[1][1] & 0xFFFFFFFF,
                                      integer_register=self.names[load.operands[0][1]], vector_register=self.names[move.operands[0][1]]))
        operations = [[row.opcode, [self.names[v] if k == 1 else v for k, v in row.operands]] for row in body[1:-4]]
        return dict(**super().plan_report(), constant_setup=constants, allocated_operations=operations,
                    arithmetic_temporaries=self.plan.arithmetic_temporaries)


def compare(name, vendor, work, tool, regs, factory, admit):
    instructions, constants, transform = CASES[name]
    alternate = name in ("mask_and_bias", "live_integer")
    base, bound, pressure = ("r13", "r11", 8) if alternate else ("rsi", "r10", 0)
    src = program(base, pressure, bound=bound, scratch=("r10d", "r10b") if alternate else ("r11d", "r11b"))
    carrier = {"mask_and_bias": "%ebx", "live_integer": "%edx"}.get(name, "%r11d")
    dest = 4 if alternate else 3
    load, store = "    vmovss (%rsi,%rax,4), %xmm0", "    vmovss %xmm0, 8(%r15)"
    assert src.count(load) == src.count(store) == 1
    ops = [load, f"    vmovd %xmm0, {carrier}", *(f"    {op} ${v}, {carrier}" for op, v in instructions), f"    vmovd {carrier}, %xmm{dest}"]
    if name == "absolute_plus_input":
        ops.append(f"    vaddss %xmm{dest}, %xmm0, %xmm{dest}")
    src = src.replace(load, "\n".join(ops)).replace(store, f"    vmovss %xmm{dest}, 8(%r15)")

    def oracle(xs, _):
        return [from_bits(transform(bits(x)) & 0xFFFFFFFF) for x in xs]

    result = programs(vendor, work, tool, base, bound, regs, source_text=src, admission=admit,
                      packed_probe=factory, observed_vector=dest, array_results=oracle, float_inputs=signed_inputs)
    result["integer_carrier"] = carrier[1:]
    allocation = result["allocation"]
    read, keep = (result["cases"][mode] for mode in ("count_reads", "keep_last_read"))
    if name == "live_integer":
        assert allocation is None
        for caller in (read, keep):
            assert caller["result_used_after_loop"] and not caller["lowered"]
            assert any(returns[-1] == ("loop_outputs", 0) for _, returns in caller["filter_returns"])
        assert not any(result["final_eight_lane_loads"].values())
        return result
    mapping = {"shrl": "VPSRLDYri", "shll": "VPSLLDYri", "andl": "VPANDYrr", "addl": "VPADDDYrr"}
    operations = allocation["allocated_operations"]
    expected = ["VMOVDQUYrr", *(mapping[op] for op, _ in instructions), "VMOVDQUYrr"]
    if name == "absolute_plus_input":
        expected.append("VADDPSYrr")
    assert [op for op, _ in operations] == expected
    assert [c["unsigned_word"] for c in allocation["constant_setup"]] == list(constants)
    for (_, args), (scalar, immediate) in zip(operations[1:1 + len(instructions)], instructions, strict=True):
        if scalar in ("shrl", "shll"):
            assert args[-1] == immediate
    assert read["lowered"] and not read["result_used_after_loop"] and not keep["lowered"] and keep["result_used_after_loop"]
    assert sum(result["final_eight_lane_loads"].values()) == 56
    if name == "sign_bit":
        words = Counter(bits(x) for a in result["alignments_mod_32"] for x in oracle(signed_inputs(a), None))
        assert set(words) == {0, 1}
        result["lane_word_counts"] = {f"{w:08x}": count for w, count in sorted(words.items())}
    return result


def run_image(name, dll, directory, tool):
    vendor, regs, factory, admit = arithmetic_target(dll, tool, IntegerProbe)
    work = directory / name
    work.mkdir()
    return name, compare(name, vendor, work, tool, regs, factory, admit)


def audit(dll, directory, tool):
    cases, totals = {}, Counter()
    # Exit after each image to release native emulation and LLVM allocations before the next comparison.
    with get_context("fork").Pool(1, maxtasksperchild=1) as worker:
        results = worker.starmap(run_image, [(name, dll, directory, tool) for name in CASES], chunksize=1)
    for name, result in results:
        a = result["allocation"]
        outputs = [o for caller in result["cases"].values() for o in caller["outputs"]]
        if a is not None:
            operations = [op for op, _ in a["allocated_operations"]]
            totals.update(bit_transfers=operations.count("VMOVDQUYrr"), packed_integer_operations=len(CASES[name][0]),
                          floating_consumers=operations.count("VADDPSYrr"), hoisted_constants=len(a["constant_setup"]),
                          arithmetic_temporaries=len(a["arithmetic_temporaries"]), live_intervals=a["live_intervals"])
        totals.update(images=1, callers=2, widened=int(a is not None), placements=len(outputs), matched_bytes=sum(o["matched_bytes"] for o in outputs),
                      hardware_calls=result["hardware_calls"], eight_lane_results=sum(result["final_eight_lane_loads"].values()))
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
