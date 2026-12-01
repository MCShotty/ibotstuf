"""Execute Intel's scalar and packed counted loops on an x86-64 AVX host."""

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import platform
import subprocess
from tempfile import TemporaryDirectory


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/vectorizer-trip-count.json"
COUNTS = (*range(1, 74), 95, 96, 97, 127, 128, 129)
ALIGNMENTS = (0, 4, 12, 28)


def assembly(pairs):
    rows = [".text"]
    for index, pair in enumerate(pairs):
        for version in ("source", "translated"):
            name = f"{version}_{index}"
            code = bytes.fromhex(pair[version]["code"])
            assert code
            # SysV arguments are the data pointer, input bound and YMM0 output buffer.
            # The fixture uses the Windows argument registers and writes RBX.
            rows.extend((f".globl {name}", f".type {name}, @function", name + ":",
                         "pushq %rbx", "pushq %r12", "subq $40, %rsp",
                         "movq %rdx, %r12", "movq %rdi, %rcx", "movq %rsi, %rdx",
                         f"call .L{name}", "vmovdqu %ymm0, (%r12)", "vzeroupper",
                         "addq $40, %rsp", "popq %r12", "popq %rbx", "ret",
                         f".size {name}, .-{name}", f".L{name}:",
                         ".byte " + ",".join(hex(value) for value in code)))
    rows.append('.section .note.GNU-stack,"",@progbits')
    return "\n".join(rows) + "\n"


def check(receipt):
    if platform.machine().lower() not in ("x86_64", "amd64") or " avx " not in Path("/proc/cpuinfo").read_text():
        raise RuntimeError("This check requires a Linux x86-64 AVX host")
    data = receipt.read_bytes()
    pairs = json.loads(data)["pairs"]
    paired, scalar_bypass, packed_last, scalar_remainder = 0, 0, 0, 0
    with TemporaryDirectory() as directory:
        root = Path(directory)
        source, library = root / "loops.S", root / "loops.so"
        source.write_text(assembly(pairs))
        subprocess.run(["cc", "-shared", "-fPIC", "-o", library, source], check=True)
        loops = ctypes.CDLL(str(library))
        raw = ctypes.create_string_buffer(4 * max(COUNTS) + 64)
        aligned = (ctypes.addressof(raw) + 31) & -32
        lane_type = ctypes.c_uint32 * 8
        for index, pair in enumerate(pairs):
            original, translated = (getattr(loops, f"{version}_{index}") for version in ("source", "translated"))
            for call in (original, translated):
                call.argtypes = (ctypes.c_void_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint32))
                call.restype = ctypes.c_uint64
            for alignment in ALIGNMENTS:
                pointer = aligned + alignment
                values = (ctypes.c_uint32 * max(COUNTS)).from_address(pointer)
                for i in range(len(values)):
                    values[i] = 0x3F000000 + 257 * i + alignment + index
                for argument in COUNTS:
                    count = argument if pair["definition"] == "MOV64rr" else 16
                    source_lanes, translated_lanes = lane_type(), lane_type()
                    assert original(pointer, argument, source_lanes) == translated(pointer, argument, translated_lanes) == count
                    scalar = [values[count - 1], 0, 0, 0, 0, 0, 0, 0]
                    assert list(source_lanes) == scalar
                    if count > 8 and count % 8 == 0:
                        assert list(translated_lanes) == list(values[count - 8:count])
                        packed_last += 1
                    else:
                        assert list(translated_lanes) == scalar
                        if count <= 8:
                            scalar_bypass += 1
                        else:
                            scalar_remainder += 1
                    paired += 1
    return dict(receipt_sha256=hashlib.sha256(data).hexdigest(), platform="Linux x86-64 AVX",
                source_fixtures=len(pairs), positive_arguments=COUNTS, data_alignments_modulo_32=ALIGNMENTS,
                paired_executions=paired, scalar_bypass=scalar_bypass, packed_final_load=packed_last,
                scalar_final_remainder=scalar_remainder,
                comparisons=["returned counter on both paths", "last scalar input word",
                             "all eight input words in the last packed load for exact multiples above eight"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, default=RECEIPT)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    result = json.dumps(check(args.receipt), indent=2) + "\n"
    if args.out:
        args.out.write_text(result)
    else:
        print(result, end="")
