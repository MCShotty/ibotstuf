"""Check Intel's scalar and eight-lane arithmetic under all four x86 rounding modes."""

import argparse
from collections import Counter
import ctypes
import hashlib
import json
import math
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone

from .check_profiled_scalar_image import require_avx_host
from .check_promoted_fallback_image import byte_directive
from .check_vectorizer_selected_outputs import ALIGNMENTS, ORACLE
from .check_vectorizer_sibling_selection import regions
from .check_vectorizer_trip_count import COUNTS


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/vectorizer-sibling-arithmetic.json"
VALUES = (-2.75, -2.5, -2.25, -2.0, -1.5, -0.875, -0.5, 0.375, 0.5, 1.5, 1.625, 2.5, 2.75, 3.0, 4.5)
MODES = (("nearest_even", round), ("down", math.floor), ("up", math.ceil), ("toward_zero", math.trunc))
ROUNDING_ORACLE = """
#include <stdint.h>
#include <xmmintrin.h>
extern uint32_t quotient_bits(float);
uint32_t quotient_at(float x, uint32_t mode) {
    unsigned prior = _mm_getcsr();
    _mm_setcsr((prior & ~0x603fu) | mode);
    uint32_t result = quotient_bits(x);
    _mm_setcsr(prior);
    return result;
}
"""


def assembly(cases):
    lines = [".text"]
    for index, case in enumerate(cases):
        for version in ("source", "returned"):
            name = f"{version}_{index}"
            image = case[version]
            packed = version == "returned" and bool(case["lowered_heads"])
            parts = regions(image, packed)
            decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            instructions = list(decoder.disasm(bytes.fromhex(image["caller"]), image["entry"]))
            arithmetic = [(i.mnemonic, i.op_str) for i in instructions if i.mnemonic in ("vaddps", "vcvtps2dq")]
            expected = ("vaddps", "ymm1, ymm0, ymm0") if case["operation"] == "double" else ("vcvtps2dq", "ymm0, ymm0")
            assert arithmetic == ([expected] if packed else [])
            start = image["entry"] + image["block_offsets"][4]
            scalar_block = [i for i in instructions if i.address >= start]
            assert scalar_block[0].address == start and scalar_block[0].mnemonic == "vmovss"
            assert scalar_block[1].mnemonic == ("vaddss" if case["operation"] == "double" else "vcvttss2si")
            lines.extend((f".globl {name}", f".type {name}, @function", name + ":", "push %rbx", "push %r12",
                          "sub $56, %rsp", "mov %r8, %r12", "stmxcsr 32(%rsp)", "mov 32(%rsp), %eax",
                          "mov %eax, 4(%r12)", "and $0xffff9fc0, %eax", "or (%r12), %eax", "mov %eax, 36(%rsp)",
                          "ldmxcsr 36(%rsp)", "mov %rcx, %r9", "mov %rdx, %r8", "mov %rsi, %rdx", "mov %rdi, %rcx",
                          f"call .L{name}_entry", "mov %r11, 8(%r12)", "vmovdqu %ymm0, 16(%r12)",
                          "vmovdqu %ymm1, 48(%r12)", "stmxcsr 80(%r12)", "ldmxcsr 32(%rsp)", "stmxcsr 84(%r12)",
                          "vzeroupper", "add $56, %rsp", "pop %r12", "pop %rbx", "ret", f".size {name}, .-{name}",
                          ".balign 32", f".L{name}_base:"))
            for offset, label, code in parts:
                lines.extend((f".org .L{name}_base+{offset}, 0xcc", f".L{name}_{label}:", byte_directive(code)))
    return "\n".join((*lines, '.section .note.GNU-stack,"",@progbits', ""))


def check(receipt):
    require_avx_host()
    flags, *_ = (line.split() for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("flags"))
    if "fma" not in flags:
        raise RuntimeError("The signature loop requires x86 FMA3")
    data = receipt.read_bytes()
    cases = json.loads(data)["cases"]
    totals, per_mode, examples = Counter(), {name: Counter() for name, _ in MODES}, {}
    with TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "loops.S").write_text(assembly(cases))
        (root / "oracle.c").write_text(ORACLE)
        (root / "round.c").write_text(ROUNDING_ORACLE)
        subprocess.run(["cc", "-shared", "-fPIC", "-O2", "-mfma", "-ffp-contract=off", "-frounding-math",
                        "-Wall", "-Werror", "-o", "loops.so", "loops.S", "oracle.c", "round.c", "-lm"], cwd=root, check=True)
        native = ctypes.CDLL(str(root / "loops.so"))
        native.quotient_at.argtypes, native.quotient_at.restype = (ctypes.c_float, ctypes.c_uint32), ctypes.c_uint32
        input_buffer = ctypes.create_string_buffer(4 * max(COUNTS) + 128)
        outputs = ctypes.create_string_buffer(max(COUNTS) + 96)
        exits, witness = ctypes.create_string_buffer(64), ctypes.create_string_buffer(112)
        for mx, (mode, rounded) in enumerate(MODES):
            csr_mode = mx << 13
            ints = [int(struct.unpack("<f", struct.pack("<I", native.quotient_at(v, csr_mode)))[0]) for v in VALUES]
            for index, case in enumerate(cases):
                calls = {name: getattr(native, f"{name}_{index}") for name in ("source", "returned")}
                for fn in calls.values():
                    fn.argtypes = (ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
                    fn.restype = ctypes.c_uint64
                op = case["operation"]
                for alignment in ALIGNMENTS:
                    start = 32 + (alignment - ctypes.addressof(input_buffer)) % 32
                    keys = [(7 * n + alignment + index) % len(VALUES) for n in range(max(COUNTS))]
                    values = [VALUES[k] for k in keys]
                    initial = bytearray(b"\xA5" * len(input_buffer))
                    struct.pack_into(f"<{len(values)}f", initial, start, *values)
                    initial = bytes(initial)
                    for count in COUNTS:
                        slot, dest = 16 + (count + index) % 7, 24 + (count + alignment) % 11
                        last = values[count - 1]
                        exit_bytes = bytearray(b"\xB6" * len(exits))
                        struct.pack_into("<I", exit_bytes, slot, ints[keys[count - 1]] & 0xffffffff)
                        struct.pack_into("<Q", exit_bytes, slot + 8, count)
                        if case["mode"] == "live_result":
                            if op == "double":
                                struct.pack_into("<f", exit_bytes, slot + 16, 2 * last)
                            else:
                                struct.pack_into("<i", exit_bytes, slot + 16, int(last))
                        expected_out = bytearray(b"\x69" * len(outputs))
                        expected_out[dest:dest + count] = bytes(ints[key] & 255 for key in keys[:count])
                        final_packed = bool(case["lowered_heads"]) and count > 8 and count % 8 == 0
                        last_eight = values[count - 8:count]
                        for version, fn in calls.items():
                            ctypes.memmove(input_buffer, initial, len(initial))
                            ctypes.memset(outputs, 0x69, len(outputs))
                            ctypes.memset(exits, 0xB6, len(exits))
                            ctypes.memset(witness, 0x53, len(witness))
                            ctypes.c_uint32.from_buffer(witness, 8).value = csr_mode
                            result = fn(ctypes.addressof(input_buffer) + start, count, ctypes.addressof(outputs) + dest,
                                        ctypes.addressof(exits) + slot, ctypes.addressof(witness) + 8)
                            assert result == count and input_buffer.raw == initial and outputs.raw == expected_out and exits.raw == exit_bytes, (
                                index, alignment, count, version, mode)
                            snapshot = witness.raw
                            original, = struct.unpack_from("<I", snapshot, 12)
                            after, restored = struct.unpack_from("<II", snapshot, 88)
                            assert after & 0x6000 == csr_mode and original == restored
                            assert snapshot[:8] == b"\x53" * 8 and snapshot[96:] == b"\x53" * 16
                            packed = version == "returned" and final_packed
                            if op == "double":
                                lanes = last_eight if packed else [last, 0, 0, 0, 0, 0, 0, 0]
                                assert snapshot[24:56] == struct.pack("<8f", *lanes)
                                assert snapshot[56:88] == struct.pack("<8f", *(2 * v for v in lanes))
                            elif packed:
                                assert snapshot[24:56] == struct.pack("<8i", *(rounded(v) for v in last_eight))
                            else:
                                assert snapshot[24:56] == struct.pack("<8f", last, 0, 0, 0, 0, 0, 0, 0)
                                assert struct.unpack_from("<i", snapshot, 16)[0] == int(last)
                        for acc in (totals, per_mode[mode]):
                            acc["paired_executions"] += 1
                            if final_packed:
                                acc["eight_lane_adds" if op == "double" else "eight_lane_conversions"] += 1
                                if op == "convert":
                                    acc["lanes_different_from_truncation"] += sum(rounded(v) != int(v) for v in last_eight)
                        if op == "convert" and final_packed and count == 16 and alignment == 0 and mode not in examples:
                            examples[mode] = dict(input=last_eight, source_truncation=[int(v) for v in last_eight],
                                                  packed=list(struct.unpack_from("<8i", snapshot, 24)))
    return dict(receipt_sha256=hashlib.sha256(data).hexdigest(), platform="Linux x86-64 AVX and FMA3",
                totals=dict(totals), by_rounding={k: dict(v) for k, v in per_mode.items()}, examples=examples,
                positive_counts=COUNTS, input_alignments_mod_32=ALIGNMENTS, domain=VALUES,
                compared=["both loops' declared outputs and surrounding bytes", "full input", "returned iteration count",
                          "final arithmetic registers", "rounding mode and exact restoration of host MXCSR"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--receipt", type=Path, default=RECEIPT)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(check(args.receipt), indent=2) + "\n")
