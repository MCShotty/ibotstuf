"""Compare implicit EAX operations, explicit short adds, and their constants in compiled Windows loops."""

import argparse
from collections import Counter
import json
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory

from .audit_intel_compiled_read_reconstruction import programs
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_float_arithmetic import arithmetic_target
from .audit_intel_vector_index_restore import index_source
from .audit_intel_vector_integer_lanes import IntegerProbe
from .audit_intel_vector_logical_arithmetic import bits, from_bits, signed_inputs
from .audit_intel_vectorizer_accumulators import install_accumulator_classifier
from .llvm19_mc import build_encoder


MASK = 0x7FFFFFFF
WORD = 0x10101
MIXED = (("ADD32ri8", "AND32i32", "OR32i32", "ADD32ri8"), lambda x: (((x + 3) & MASK) | WORD) + 3)
CASES = {
    "absolute": (("AND32i32",), lambda x: x & MASK),
    "set_bits": (("OR32i32",), lambda x: x | WORD),
    "wide_add": (("ADD32i32",), lambda x: x + WORD),
    "shared_add_or": (("ADD32i32", "OR32i32"), lambda x: (x + WORD) | WORD),
    "mixed_add_mask_or": MIXED,
    "mixed_add_mask_or_saved_index": MIXED,
}

# The prefix is checked against bytes from the linked image before comparing either implementation.
OPERATIONS = {
    "ADD32ri8": ("addl", 3, "83c0", "VPADDDYrr"),
    "ADD32i32": ("addl", WORD, "05", "VPADDDYrr"),
    "AND32i32": ("andl", MASK, "25", "VPANDYrr"),
    "OR32i32": ("orl", WORD, "0d", "VPORYrr"),
}


class AccumulatorLaneProbe(IntegerProbe):
    def __init__(self, vendor, *args, **kwargs):
        super().__init__(vendor, *args, **kwargs)
        install_accumulator_classifier(self, vendor)


def run_image(name, dll, directory, tool):
    opcodes, transform = CASES[name]
    vendor, registers, factory, admit = arithmetic_target(dll, tool, AccumulatorLaneProbe)
    corrected_index = name == "mixed_add_mask_or_saved_index"
    index = "r8" if corrected_index else "r11"
    source = index_source("rsi", index, False)
    load = f"    vmovss (%rsi,%{index},4), %xmm0"
    store = "    vmovss %xmm0, 8(%r15)"
    assert source.count(load) == source.count(store) == 1
    arithmetic = [f"    {OPERATIONS[op][0]} ${OPERATIONS[op][1]}, %eax" for op in opcodes]
    source = source.replace(load, "\n".join([load, "    vmovd %xmm0, %eax", *arithmetic, "    vmovd %eax, %xmm3"]))
    source = source.replace(store, "    vmovss %xmm3, 8(%r15)")
    scalar_encodings = []

    def observe_input(helper, graph, helper_rva, rva, image, cs):
        body, = (b for b in graph.blocks if any(r.instruction.opcode == "VMOVPDI2DIrr" for r in b))
        assert body[0].instruction.operands[3] == (1, registers[index.upper()])
        observed = []
        for row, opcode in zip(body[2:-4], opcodes, strict=True):
            _, value, prefix, _ = OPERATIONS[opcode]
            assert row.instruction.opcode == opcode
            raw = image.get_data(row.address, row.size)
            size = 1 if opcode == "ADD32ri8" else 4
            assert raw == bytes.fromhex(prefix) + value.to_bytes(size, "little")
            observed.append(dict(opcode=opcode, bytes=raw.hex()))
        scalar_encodings.append(observed)
        return admit(helper, graph, helper_rva, rva, image, cs)

    def oracle(xs, _):
        return [from_bits(transform(bits(x)) & 0xFFFFFFFF) for x in xs]

    work = directory / name
    work.mkdir()
    result = programs(vendor, work, tool, "rsi", "r10", registers, source_text=source, admission=observe_input,
                      packed_probe=factory, observed_vector=3, array_results=oracle, float_inputs=signed_inputs,
                      execute_corrected_index=corrected_index)
    read, keep = (result["cases"][mode] for mode in ("count_reads", "keep_last_read"))
    assert read["lowered"] and not read["result_used_after_loop"]
    assert not keep["lowered"] and keep["result_used_after_loop"]
    assert sum(result["final_eight_lane_loads"].values()) == 56
    assert len(scalar_encodings) == 2 and scalar_encodings[0] == scalar_encodings[1]
    result["source_arithmetic"] = scalar_encodings[0]
    allocation = result["allocation"]
    result["source_index"] = index.upper()
    assert (index.upper() in allocation["saved"]) == corrected_index
    if corrected_index:
        assert all(o["executed_sha256"] != o["sha256"] for o in read["outputs"])
        assert all(o["executed_sha256"] == o["sha256"] for o in keep["outputs"])
    constants = {c["unsigned_word"]: c["vector_register"] for c in allocation["constant_setup"]}
    assert [c["unsigned_word"] for c in allocation["constant_setup"]] == list(dict.fromkeys(OPERATIONS[op][1] for op in opcodes))
    ops = allocation["allocated_operations"]
    assert ops[0][0] == ops[-1][0] == "VMOVDQUYrr"
    current = ops[0][1][0]
    for (packed, (dest, left, right)), scalar in zip(ops[1:-1], opcodes, strict=True):
        _, value, _, expected = OPERATIONS[scalar]
        assert packed == expected and constants[value] != current
        if scalar == "ADD32ri8":
            assert (left, right) == (current, constants[value])
        else:
            assert (left, right) == (constants[value], current)
        current = dest
    assert ops[-1][1][1] == current
    return name, result


def audit(dll, directory, tool):
    with get_context("fork").Pool(1, maxtasksperchild=1) as worker:
        results = worker.starmap(run_image, [(n, dll, directory, tool) for n in CASES], chunksize=1)
    cases, totals = dict(results), Counter()
    for name, case in results:
        ops, _ = CASES[name]
        a = case["allocation"]
        outputs = [o for mode in case["cases"].values() for o in mode["outputs"]]
        corrected = sum(o["executed_sha256"] != o["sha256"] for o in outputs if "executed_sha256" in o)
        totals.update(images=1, callers=2, widened=1, scalar=1, implicit_operations=sum(op != "ADD32ri8" for op in ops),
                      explicit_operations=ops.count("ADD32ri8"), hoisted_constants=len(a["constant_setup"]),
                      live_intervals=a["live_intervals"], placements=len(outputs), matched_bytes=sum(o["matched_bytes"] for o in outputs),
                      corrected_index_placements=corrected, hardware_calls=case["hardware_calls"],
                      eight_lane_results=sum(case["final_eight_lane_loads"].values()))
    assert len({case["source_pe_sha256"] for case in cases.values()}) == len(cases)
    return dict(sha256=REFERENCE_SHA256, totals=dict(totals), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        work = Path(temp)
        report = audit(args.dll, work, build_encoder(work))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
