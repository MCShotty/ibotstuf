"""Run linked float-to-integer loops through Intel's compiler and compare both packed conversions under all MXCSR modes."""

import argparse
from collections import Counter
import ctypes
import json
import math
from multiprocessing import get_context
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone

from ibot.reference.vector_lift_operands import llvm_lift_tables
from ibot.reference.vector_read_allocation import ReadCallee, lower_allocated_float_read
from .audit_intel_compiled_read_reconstruction import place, programs, source_function
from .audit_intel_compiled_sibling_loads import check_hardware
from .audit_intel_compiled_vectorizer_admission import digest
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vector_float_arithmetic import arithmetic_target
from .audit_intel_vector_integer_lanes import IntegerProbe
from .audit_intel_vector_read_allocation import target_registers
from .audit_intel_vector_register_discovery import program
from .audit_intel_vector_result_consumers import linked_models
from .audit_intel_vector_special_arithmetic import inputs
from .check_vectorizer_sibling_arithmetic import MODES
from .llvm19_mc import build_encoder, register_aliases


CONVERT_FIRST = "vcvttss2si %xmm0, %ebx"
DOUBLE = "vaddss %xmm0, %xmm0, %xmm2"
CONVERT_DOUBLE = "vcvttss2si %xmm2, %r11d"
RETURN_FLOAT = ("vcvtsi2ssl %r11d, %xmm0, %xmm3", "vmovaps %xmm3, %xmm4")
LOOPS = {
    "round_trip": ("vcvttss2si %xmm0, %r11d", *RETURN_FLOAT),
    "integer_bias": (CONVERT_FIRST, "addl $3, %ebx", "vcvtsi2ssl %ebx, %xmm0, %xmm3", "vmovaps %xmm3, %xmm4"),
    "double_first": (DOUBLE, CONVERT_DOUBLE, *RETURN_FLOAT),
    "two_live_integers": (CONVERT_FIRST, DOUBLE, CONVERT_DOUBLE, "vcvtsi2ssl %ebx, %xmm0, %xmm3",
                          "vcvtsi2ssl %r11d, %xmm0, %xmm4", "vsubss %xmm3, %xmm4, %xmm4"),
}
# These bit patterns are supplied to the linked source and both packed versions on the round-trip path.
LIMIT_WORDS = (0x00000000, 0x80000000, 0x00000001, 0x80000001, 0x3F000000, 0xBF000000, 0x3FC00000, 0xBFC00000,
               0x4EFFFFFF, 0x4F000000, 0xCF000000, 0xCF000001, 0x7F7FFFFF, 0x7F800000, 0xFF800000, 0x7FC12345)
MODE_WRAPPER = """
#include <stdint.h>
#include <xmmintrin.h>
typedef uint64_t (*entry_t)(void *, const void *, uint64_t, void *, void *);
uint64_t invoke(entry_t entry, unsigned mode, void *out, const void *xs, uint64_t n,
                void *record, void *lanes, uint32_t *state) {
    unsigned saved = _mm_getcsr();
    _mm_setcsr(0x1f80u | (mode << 13));
    uint64_t result = entry(out, xs, n, record, lanes);
    state[0] = _mm_getcsr();
    _mm_setcsr(saved);
    state[1] = saved;
    state[2] = _mm_getcsr();
    return result;
}
"""


def source_text(name):
    source = program("rsi", 0)
    load, store = "    vmovss (%rsi,%rax,4), %xmm0", "    vmovss %xmm0, 8(%r15)"
    assert source.count(load) == source.count(store) == 1
    return source.replace(load, "\n".join((load, *("    " + op for op in LOOPS[name])))).replace(store, "    vmovss %xmm4, 8(%r15)")


def lane_value(name, x, operation, mode):
    def i32(value):
        if math.isfinite(value):
            n = operation(value)
            if -(1 << 31) <= n < 1 << 31:
                return n
        return -(1 << 31)

    if name == "two_live_integers":
        difference = i32(2 * x) - i32(x)
        return -0.0 if not difference and mode == "down" else float(difference)
    return float(i32(2 * x if name == "double_first" else x) + (3 if name == "integer_bias" else 0))


def check_modes(work, name):
    (work / "modes.c").write_text(MODE_WRAPPER)
    subprocess.run(["gcc", "-O2", "-fPIC", "-shared", "modes.c", "-o", "modes.so"], cwd=work, check=True)
    invoke = ctypes.CDLL(str(work / "modes.so")).invoke
    ptr, word = ctypes.c_void_p, ctypes.c_uint32
    invoke.argtypes, invoke.restype = [ptr, word, ptr, ptr, ctypes.c_uint64, ptr, ptr, ctypes.POINTER(word)], ctypes.c_uint64
    original = ctypes.CDLL(str(work / "numeric.so"))
    fixed = ctypes.CDLL(str(work / "corrected" / "numeric.so"))
    entries = [("source", original.count_reads_source), ("intel", original.count_reads_below), ("intel", original.count_reads_above),
               ("corrected", fixed.corrected_below), ("corrected", fixed.corrected_above)]
    domains = {"fractions": inputs}
    if name == "round_trip":
        words = struct.unpack("<16f", struct.pack("<16I", *LIMIT_WORDS))
        domains["limits"] = lambda alignment: [words[(i + alignment // 4) % len(words)] for i in range(65)]
    records = {}
    for domain, make_inputs in domains.items():
        by_mode = {}
        for mode_id, (mode, rounded) in enumerate(MODES):
            counts = Counter()
            for alignment in (0, 4, 12, 28):
                xs = make_inputs(alignment)
                initial = bytearray(b"\xd1" * 368)
                buf = ctypes.create_string_buffer(len(initial))
                start = 32 + (alignment - ctypes.addressof(buf)) % 32
                struct.pack_into("<65f", initial, start, *xs)
                ctypes.memmove(buf, bytes(initial), len(initial))
                scalar = [lane_value(name, x, math.trunc, mode) for x in xs]
                intel = [lane_value(name, x, rounded, mode) for x in xs]
                for n in range(66):
                    reference_output = None
                    wide = n > 8 and n % 8 == 0
                    if wide:
                        counts["lanes_distinguishing_round_from_truncate"] += sum(
                            struct.pack("<f", a) != struct.pack("<f", b) for a, b in zip(intel[n-8:n], scalar[n-8:n], strict=True))
                    for role, entry in entries:
                        out, record, lanes = [ctypes.create_string_buffer(b"\xa5" * size, size) for size in (100, 48, 64)]
                        state = (word * 3)()
                        returned = invoke(entry, mode_id, ctypes.byref(out, 16), ctypes.byref(buf, start), n,
                                          ctypes.byref(record, 16), ctypes.byref(lanes, 16), state)
                        assert returned == n and state[0] & ~0x3F == (0x1F80 | mode_id << 13) and state[1] == state[2]
                        assert record.raw == b"\xa5" * 16 + struct.pack("<Q", n) + b"\xa5" * 24
                        assert buf.raw == initial and out.raw[:16] == b"\xa5" * 16 and out.raw[16+n:] == b"\xa5" * (84-n)
                        if role == "source":
                            reference_output = out.raw
                        else:
                            assert out.raw == reference_output
                        if wide and role != "source":
                            values = (intel if role == "intel" else scalar)[n-8:n]
                            counts[role + "_eight_lane_results"] += 1
                        else:
                            values = [scalar[n-1] if n else 0.0] + [0.0] * 7
                        assert lanes.raw == b"\xa5" * 16 + struct.pack("<8f", *values) + b"\xa5" * 16, (name, mode, n, role)
                        counts[role + "_executions"] += 1
            assert bool(counts["lanes_distinguishing_round_from_truncate"]) == (mode != "toward_zero")
            by_mode[mode] = dict(counts)
        records[domain] = by_mode
    return records


def run_image(name, dll, directory, tool):
    work = directory / name
    work.mkdir()
    vendor, registers, factory, admit = arithmetic_target(dll, tool, IntegerProbe)
    helper_rva = None
    corrected = None

    def admission(helper, caller, hrva, crva, image, cs):
        nonlocal helper_rva, corrected
        if corrected is None:
            tables = llvm_lift_tables(tool)
            hm, cm, _ = linked_models(tables, helper, caller, hrva, crva)
            header, = (i for i, rows in enumerate(caller.blocks) if i in caller.predecessors[i]
                       and not any(r.instruction.opcode == "CALL64pcrel32" for r in rows))
            preheader, = (i for i in caller.predecessors[header] if i != header)
            corrected, analysis = lower_allocated_float_read(
                source_function(caller, hrva), preheader, header, registers, target_registers(vendor, tables, register_aliases(tool)),
                crva, cm.settled, dict(enumerate(cm.parents)), cm.calls, {hrva: ReadCallee(hm.settled, hm.outputs, hm.decoded)})
            assert analysis.allocation is not None
            helper_rva = hrva
        return admit(helper, caller, hrva, crva, image, cs)

    def scalar(xs, fmaf):
        return [lane_value(name, x, math.trunc, "nearest_even") for x in xs]

    def exact_lanes(xs, count, wide, values, fmaf):
        return [lane_value(name, x, round, "nearest_even") for x in xs[count-8:count]] if wide else values

    result = programs(vendor, work, tool, "rsi", "r10", registers, source_text=source_text(name), admission=admission,
                      packed_probe=factory, observed_vector=4, array_results=scalar, float_inputs=inputs, packed_exit_lanes=exact_lanes)
    operations = result["allocation"]["allocated_operations"]
    count = 2 if name == "two_live_integers" else 1
    assert sum(op == "VCVTPS2DQYrr" for op, _ in operations) == count
    memory = bytearray((work / "numeric-image.bin").read_bytes())
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    entries, outputs = {}, []
    for direction, output in zip(("below", "above"), result["cases"]["count_reads"]["outputs"], strict=True):
        start, size = output["placement"], output["matched_bytes"]
        before = bytes(memory[start:start + size])
        after = place(corrected, start, helper_rva, tool)
        assert len(after) == size and digest(before) == output["sha256"]
        instructions = zip(decoder.disasm(before, start), decoder.disasm(after, start), strict=True)
        changed = [(a, b) for a, b in instructions if a.bytes != b.bytes]
        assert len(changed) == count
        for a, b in changed:
            assert (a.mnemonic, b.mnemonic) == ("vcvtps2dq", "vcvttps2dq") and (a.address, a.op_str) == (b.address, b.op_str)
        outputs.append(dict(placement=start, bytes=size, sha256=digest(after), changed_offsets=[a.address-start for a, _ in changed]))
        memory[start:start + size] = after
        entries["corrected_" + direction] = start, True
    corrected_dir = work / "corrected"
    corrected_dir.mkdir()
    checked = check_hardware(corrected_dir, memory, entries, observed_vector=4, array_results=scalar, float_inputs=inputs)
    return name, dict(**result, corrected=dict(outputs=outputs, **checked), rounding_modes=check_modes(work, name))


def audit(dll, directory, tool):
    with get_context("fork").Pool(1, maxtasksperchild=1) as workers:
        cases = dict(workers.starmap(run_image, [(name, dll, directory, tool) for name in LOOPS], chunksize=1))
    assert len({case["source_pe_sha256"] for case in cases.values()}) == len(LOOPS)
    counts = Counter()
    for case in cases.values():
        outputs = [out for caller in case["cases"].values() for out in caller["outputs"]]
        counts.update(images=1, exact_placements=len(outputs), exact_bytes=sum(out["matched_bytes"] for out in outputs),
                      corrected_placements=len(case["corrected"]["outputs"]),
                      corrected_opcode_changes=sum(len(o["changed_offsets"]) for o in case["corrected"]["outputs"]),
                      initial_hardware_calls=case["hardware_calls"] + case["corrected"]["hardware_calls"])
        for modes in case["rounding_modes"].values():
            for results in modes.values():
                counts.update(results)
    return dict(sha256=REFERENCE_SHA256, totals=dict(counts), round_trip_limit_input_words=[f"{w:08x}" for w in LIMIT_WORDS], cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        wd = Path(tmp)
        result = audit(args.dll, wd, build_encoder(wd))
    args.out.write_text(json.dumps(result, indent=2) + "\n")
