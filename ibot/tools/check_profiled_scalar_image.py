"""Compare source and translated scalar-loop PE entries on a Linux x86-64 AVX host."""

import argparse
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


def assembly(cases, callee=False):
    rows = [".text"]
    for i, case in enumerate(cases):
        for version in ("source", "output"):
            name = f"{version}_{i}"
            text = bytes.fromhex(case[version + "_text"])
            entry = case[version + ("_callee_entry" if callee else "_entry")]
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


def exercise(cases, callee):
    matches = retained = taken_count = trips = 0
    with TemporaryDirectory() as tmp:
        source, library = Path(tmp) / "callers.S", Path(tmp) / "callers.so"
        source.write_text(assembly(cases, callee))
        subprocess.run(["cc", "-shared", "-nostdlib", "-o", library, source], check=True)
        native = ctypes.CDLL(str(library))
        for i, case in enumerate(cases):
            functions = [getattr(native, f"{version}_{i}") for version in ("source", "output")]
            for fn in functions:
                fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
                fn.restype = None
            for (rcx, rdx), equal, count, rounding, sticky, seed in product(
                OPERANDS, (False, True), (1, 2, 7), range(4), (0, 0x21), range(2)
            ):
                taken = equal if case["condition"] == 4 else not equal
                expected = rcx if taken else rdx
                r8 = 0xDEADBEEF12345678 ^ seed
                r9 = r8 ^ int(not equal)
                vectors = bytes((37 * j + 19 * seed + 11) & 255 for j in range(96))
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
                assert translated[4:16] == translated[36:48] == vectors[36:48]
                assert translated[16:32] == translated[48:64] == bytes(16) and translated[64:96] == vectors[64:96]
                integer, = struct.unpack("<i", struct.pack("<I", expected & 0xFFFFFFFF))
                if abs(integer) <= 7:
                    assert translated[:4] == struct.pack("<f", integer)
                    assert translated[32:36] == struct.pack("<f", integer * integer)
                matches += 1
                retained += case["retained"]
                taken_count += taken
                trips += count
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


def check(receipt=RECEIPT, *, both_entries=False):
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise RuntimeError("The host replay uses the Linux x86-64 calling convention")
    flags = next(line.split() for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("flags"))
    if "avx" not in flags:
        raise RuntimeError("The emitted instructions require host AVX support")
    data = receipt.read_bytes()
    report = json.loads(data)
    cases = report["cases"]
    assert len(cases) == report["totals"]["images"] and cases
    result = dict(receipt_sha256=hashlib.sha256(data).hexdigest(), platform="Linux x86-64 AVX", pe_fixtures=len(cases))
    caller = exercise(cases, False)
    if both_entries:
        callee = exercise(cases, True)
        return dict(**result, matched_entry_executions=caller["matched_caller_executions"] + callee["matched_callee_executions"],
                    caller=caller, callee=callee)
    return dict(**result, **caller)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, default=RECEIPT)
    parser.add_argument("--both-entries", action="store_true", help="also replay the separate callee entries recorded in the PE receipt")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    rendered = json.dumps(check(args.receipt, both_entries=args.both_entries), indent=2) + "\n"
    if args.out:
        args.out.write_text(rendered)
    else:
        print(rendered, end="")
