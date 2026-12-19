"""Compare the original and iBOT-emitted scalar join bytes on a Linux x86-64 AVX host."""

import argparse
import ctypes
import hashlib
from itertools import product
import json
import platform
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/profiled-scalar-merge.json"


def assembly(pairs):
    rows = [".text"]
    for i, (dest, merge, source, parts) in enumerate(pairs):
        assert dest != merge and 15 not in (dest, merge) and len(parts) == 3
        for version, instructions in (("source", (source,)), ("output", parts), ("missing_restore", (parts[0], parts[2]))):
            name = f"{version}_{i}"
            # SysV arguments carry the input state, output state and iteration count.
            rows.extend((f".globl {name}", f".type {name}, @function", name + ":", "subq $8, %rsp",
                         "stmxcsr (%rsp)", "ldmxcsr 100(%rdi)", "movl 96(%rdi), %eax"))
            for offset, register in ((0, dest), (32, merge), (64, 15)):
                rows.append(f"vmovdqu {offset}(%rdi), %ymm{register}")
            rows.append(f".L{name}:")
            for raw in instructions:
                rows.append(".byte " + ",".join(map(hex, bytes.fromhex(raw))))
            rows.extend(("subl $1, %edx", f"jnz .L{name}"))
            for offset, register in ((0, dest), (32, merge), (64, 15)):
                rows.append(f"vmovdqu %ymm{register}, {offset}(%rsi)")
            rows.extend(("stmxcsr 96(%rsi)", "ldmxcsr (%rsp)", "addq $8, %rsp", "vzeroupper", "ret"))
    rows.append('.section .note.GNU-stack,"",@progbits')
    return "\n".join(rows) + "\n"


def check(receipt=RECEIPT):
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise RuntimeError("The host replay uses the Linux x86-64 calling convention")
    flags = next(line.split() for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("flags"))
    if "avx" not in flags:
        raise RuntimeError("The emitted instructions require host AVX support")
    data = receipt.read_bytes()
    cases = json.loads(data)["cases"]
    pairs = sorted({(c["destination"], c["merge"], c["source"], tuple(c["emitted_instructions"]))
                    for c in cases if c["changed"]})
    assert len(pairs) == 2 and all("".join(c["emitted_instructions"]) == c["emitted"] for c in cases)
    values = (0, 1, -1, 3, -7, (1 << 24) - 1, (1 << 24) + 1, -(1 << 24) - 1, (1 << 31) - 1, -(1 << 31))
    matches = missing_restore_differences = 0
    with TemporaryDirectory() as tmp:
        code, library = Path(tmp) / "joins.S", Path(tmp) / "joins.so"
        code.write_text(assembly(pairs))
        subprocess.run(["cc", "-shared", "-nostdlib", "-o", library, code], check=True)
        native = ctypes.CDLL(str(library))
        for pair_index in range(len(pairs)):
            functions = [getattr(native, f"{name}_{pair_index}") for name in ("source", "output", "missing_restore")]
            for fn in functions:
                fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
                fn.restype = None
            for seed, value, rounding, sticky, count in product(range(3), values, range(4), (0, 0x21), (1, 2, 7)):
                registers = bytes((seed * 11 + byte * 37 + 29) & 255 for byte in range(96))
                mxcsr = 0x1F80 | (rounding << 13) | sticky
                initial = registers + struct.pack("<iI", value, mxcsr)
                outputs = []
                for fn in functions:
                    out = ctypes.create_string_buffer(100)
                    fn(initial, out, count)
                    outputs.append(out.raw)
                source, emitted, missing = outputs
                assert source == emitted
                assert emitted[4:16] == emitted[36:48] == registers[36:48]
                assert emitted[16:32] == emitted[48:64] == bytes(16) and emitted[64:96] == registers[64:96]
                result_status, = struct.unpack_from("<I", emitted, 96)
                assert result_status & ~63 == mxcsr & ~63
                if abs(value) <= 7:
                    assert emitted[:4] == struct.pack("<f", value) and emitted[32:36] == struct.pack("<f", value * value)
                assert missing[4:16] == registers[68:80] != source[4:16]
                assert missing[:4] == source[:4] and missing[32:36] == source[32:36] and missing[96:] == source[96:]
                matches += 1
                missing_restore_differences += 1
    return dict(receipt_sha256=hashlib.sha256(data).hexdigest(), platform="Linux x86-64 AVX", register_pairs=len(pairs),
                integer_inputs=len(values), rounding_modes=4, initial_status_values=2, initial_vector_patterns=3,
                iteration_counts=[1, 2, 7], matching_source_and_emitted_states=matches,
                omitted_restore_upper_lane_mismatches=missing_restore_differences,
                compared=["destination YMM", "merge-source YMM", "XMM15 and upper YMM15", "MXCSR"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, default=RECEIPT)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    report = json.dumps(check(args.receipt), indent=2) + "\n"
    if args.out:
        args.out.write_text(report)
    else:
        print(report, end="")
