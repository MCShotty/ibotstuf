"""Compare source and translated scalar-loop PE entries on a Linux x86-64 AVX host."""

import argparse
from contextlib import contextmanager
import ctypes
import hashlib
from itertools import product
import json
from pathlib import Path
import platform
import struct
import subprocess
from tempfile import TemporaryDirectory


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/profiled-scalar-image.json"
MASK64 = (1 << 64) - 1
OPERANDS = ((0, MASK64), (0x1122334400000003, 0xAABBCCDDFFFFFFF9),
            (0xCAFEBABE01000001, 0x12345678FEFFFFFF), (0x7FFFFFFF, 0x80000000))


def assembly(cases, callee=False, *, secondary=False):
    rows = [".text"]
    entry_field = "_callee_entry" if callee else "_entry"
    if secondary:
        entry_field = "_secondary_entry"
    for i, case in enumerate(cases):
        for version in ("source", "output"):
            name = f"{version}_{i}"
            text = bytes.fromhex(case[version + "_text"])
            entry = case[version + entry_field]
            assert 0 <= entry < len(text)
            rows.extend((".balign 16", f".Ltext_{name}:", ".byte " + ",".join(map(hex, text)),
                         f".globl {name}", f".type {name}, @function", f"{name}:",
                         "pushq %r12", "movq %rsi, %r12", "subq $48, %rsp",
                         "stmxcsr 32(%rsp)", "movq %rsp, 40(%rsp)", "ldmxcsr 136(%rdi)"))
            for offset, register in ((0, 1), (32, 2), (64, 15)):
                rows.append(f"vmovdqu {offset}(%rdi), %ymm{register}")
            for offset, register in ((96, "rcx"), (104, "rdx"), (112, "r8"), (120, "r9"), (128, "r10")):
                rows.append(f"movq {offset}(%rdi), %{register}")
            if callee:
                # Reproduce the source caller's incoming accumulator and flags at the direct callee entry.
                rows.extend(("movq %rcx, %rax", "cmpq %r9, %r8", "pushfq", "popq %r11", "movq %r11, 164(%r12)"))
            # Both entry types receive Windows shadow space and the usual 16-byte pre-call alignment.
            rows.extend((f"call .Ltext_{name}+{entry}", "pushfq", "popq %r11"))
            for offset, register in ((0, 1), (32, 2), (64, 15)):
                rows.append(f"vmovdqu %ymm{register}, {offset}(%r12)")
            for offset, register in ((96, "rax"), (104, "rcx"), (112, "rdx"), (120, "r8"), (128, "r9"), (136, "r10")):
                rows.append(f"movq %{register}, {offset}(%r12)")
            rows.extend(("movq %rsp, %rax", "subq 40(%rsp), %rax", "movq %rax, 144(%r12)",
                         "andq $0x8d5, %r11", "movq %r11, 152(%r12)", "stmxcsr 160(%r12)",
                         "ldmxcsr 32(%rsp)", "addq $48, %rsp", "popq %r12", "vzeroupper", "ret"))
    rows.append('.section .note.GNU-stack,"",@progbits')
    return "\n".join(rows) + "\n"


@contextmanager
def compiled_pairs(code, count):
    with TemporaryDirectory() as tmp:
        source, library = Path(tmp) / "callers.S", Path(tmp) / "callers.so"
        source.write_text(code)
        subprocess.run(["cc", "-shared", "-nostdlib", "-o", library, source], check=True)
        native = ctypes.CDLL(str(library))
        pairs = []
        for i in range(count):
            pair = [getattr(native, f"{version}_{i}") for version in ("source", "output")]
            for fn in pair:
                fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
                fn.restype = None
            pairs.append(pair)
        yield pairs


def compiled_entries(cases, callee, secondary):
    return compiled_pairs(assembly(cases, callee, secondary=secondary), len(cases))


def exercise(cases, callee, *, secondary=False):
    matches = retained = taken_count = trips = 0
    with compiled_entries(cases, callee, secondary) as pairs:
        for i, (case, functions) in enumerate(zip(cases, pairs, strict=True)):
            caller_converts = case.get("convert_in") == "caller"
            multiply_only = callee and caller_converts
            for (rcx, rdx), equal, count, rounding, sticky, seed in product(
                OPERANDS, (False, True), (1, 2, 7), range(4), (0, 0x21), range(2)
            ):
                taken = equal if case["condition"] == 4 else not equal
                expected = rcx if secondary or taken else rdx
                r8 = 0xDEADBEEF12345678 ^ seed
                r9 = r8 ^ int(not equal)
                vectors = bytes((37 * j + 19 * seed + 11) & 255 for j in range(96))
                if multiply_only:
                    incoming_scalar = (-3.0, 0.5)[seed]
                    vectors = struct.pack("<f", incoming_scalar) + vectors[4:]
                mxcsr = 0x1F80 | rounding << 13 | sticky
                initial = vectors + struct.pack("<5QI", rcx, rdx, r8, r9, count, mxcsr)
                outputs = []
                for fn in functions:
                    output = ctypes.create_string_buffer(172 if callee else 164)
                    fn(initial, output)
                    outputs.append(output.raw)
                original, translated = outputs
                assert original == translated, (i, count, rounding, rcx, rdx, equal)
                results = struct.unpack_from("<8QI", translated, 96)
                flags = 0x44  # The last loop decrement reached zero.
                if callee:
                    flags = struct.unpack_from("<Q", original, 164)[0] & 0x8D5
                    assert bool(flags & 0x40) == equal
                assert results[:8] == (expected, rcx, rdx, r8, r9, count if callee else 0, 0, flags)
                assert results[8] & ~63 == mxcsr & ~63
                assert translated[64:96] == vectors[64:96]
                if multiply_only:
                    assert translated[:32] == vectors[:32]
                    assert translated[32:64] == struct.pack("<f", incoming_scalar ** 2) + vectors[4:16] + bytes(16)
                    assert results[8] == mxcsr
                else:
                    assert translated[4:16] == translated[36:48] == vectors[36:48]
                    assert translated[16:32] == translated[48:64] == bytes(16)
                    convert_input = rcx if caller_converts else expected
                    integer, = struct.unpack("<i", struct.pack("<I", convert_input & 0xFFFFFFFF))
                    if abs(integer) <= 7:
                        assert translated[:4] == struct.pack("<f", integer)
                        assert translated[32:36] == struct.pack("<f", integer * integer)
                matches += 1
                retained += case["retained"]
                taken_count += taken
                trips += count
    if secondary:
        return dict(matched_secondary_executions=matches, preserved_loop_counter_inputs=[1, 2, 7], rounding_modes=4,
                    compared=["incoming accumulator, four input registers and unchanged R10", "return stack depth",
                              "six incoming arithmetic flags", "complete YMM1, YMM2 and YMM15", "MXCSR"])
    if callee:
        return dict(matched_callee_executions=matches, taken_source_condition=taken_count,
                    fallthrough_source_condition=matches - taken_count, preserved_loop_counter_inputs=[1, 2, 7],
                    rounding_modes=4, compared=["return value, four input registers and unchanged R10", "return stack depth",
                                                "six incoming arithmetic flags", "complete YMM1, YMM2 and YMM15", "MXCSR"])
    return dict(matched_caller_executions=matches, retained_split_comparisons=retained,
                rolled_back_split_comparisons=matches - retained, taken_source_condition=taken_count,
                fallthrough_source_condition=matches - taken_count, supplied_trip_counts=[1, 2, 7],
                total_requested_iterations_per_version=trips, rounding_modes=4,
                compared=["return value, four input registers and exhausted loop counter", "return stack depth",
                          "six arithmetic flags", "complete YMM1, YMM2 and YMM15", "MXCSR"])


def recovery_controls(cases):
    controls = []
    for owner in ("caller", "callee"):
        case = next(c for c in cases if c["changed"] and c["convert_in"] == owner)
        code = bytearray.fromhex(case["output_text"])
        (fn, offset, _, _, encoded), = [r for r in case["scalars"] if r[2] == "vmovss"]
        assert fn == owner and code[offset:offset + 4].hex() == encoded == "c5ea10c9"
        code[offset:offset + 4] = bytes.fromhex("0f1f4000")
        controls.append(dict(case, output_text=code.hex()))
    differing, matching = 0, 0
    for entry in ("caller", "callee", "secondary"):
        direct = entry != "caller"
        with compiled_entries(controls, direct, entry == "secondary") as pairs:
            for case, functions in zip(controls, pairs, strict=True):
                for seed in (0, 1):
                    vectors = bytes((37 * j + 19 * seed + 11) & 255 for j in range(96))
                    initial = vectors + struct.pack("<5QI", 3, MASK64 - 6, 3, 3 ^ seed, 2, 0x1F80)
                    outputs = []
                    for fn in functions:
                        result = ctypes.create_string_buffer(172 if direct else 164)
                        fn(initial, result)
                        outputs.append(result.raw)
                    original, damaged = outputs
                    expected = bytearray(original)
                    if entry == "caller" or case["convert_in"] == "callee":
                        assert original[4:16] == original[36:48] == vectors[36:48] != vectors[68:80]
                        expected[4:16] = expected[36:48] = vectors[68:80]
                        differing += 1
                    else:
                        matching += 1
                    assert damaged == expected
    return dict(substituted_instruction="VMOVSS replaced by a same-size NOP in one caller and one callee",
                detected_upper_lane_differences=differing, entries_bypassing_the_edit=matching,
                affected_bits="bits 32 through 127 of YMM1 and YMM2")


def require_avx_host():
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise RuntimeError("The host replay uses the Linux x86-64 calling convention")
    flags = next(line.split() for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("flags"))
    if "avx" not in flags:
        raise RuntimeError("The emitted instructions require host AVX support")


def check(receipt=RECEIPT, *, both_entries=False, all_entries=False, check_recovery=False):
    require_avx_host()
    data = receipt.read_bytes()
    report = json.loads(data)
    cases = report["cases"]
    assert len(cases) == report["totals"]["images"] and cases
    result = dict(receipt_sha256=hashlib.sha256(data).hexdigest(), platform="Linux x86-64 AVX", pe_fixtures=len(cases))
    if check_recovery:
        result["recovery_controls"] = recovery_controls(cases)
    caller = exercise(cases, False)
    if all_entries or both_entries:
        callee = exercise(cases, True)
        matches = caller["matched_caller_executions"] + callee["matched_callee_executions"]
        if all_entries:
            secondary = exercise(cases, True, secondary=True)
            return dict(**result, matched_entry_executions=matches + secondary["matched_secondary_executions"],
                        caller=caller, callee=callee, secondary=secondary)
        return dict(**result, matched_entry_executions=matches, caller=caller, callee=callee)
    return dict(**result, **caller)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, default=RECEIPT)
    parser.add_argument("--both-entries", action="store_true", help="also replay the separate callee entries recorded in the PE receipt")
    parser.add_argument("--all-entries", action="store_true", help="also replay the primary and registered secondary callee entries")
    parser.add_argument("--check-recovery", action="store_true", help="test the recorded caller and callee lane restores")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    report = check(args.receipt, both_entries=args.both_entries, all_entries=args.all_entries, check_recovery=args.check_recovery)
    rendered = json.dumps(report, indent=2) + "\n"
    if args.out:
        args.out.write_text(rendered)
    else:
        print(rendered, end="")
