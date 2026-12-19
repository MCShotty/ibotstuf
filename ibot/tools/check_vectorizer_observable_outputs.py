"""Compare return values and complete data buffers for the audited scalar and translated loops."""

import argparse
from collections import Counter
import ctypes
import hashlib
import json
from pathlib import Path
import platform
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

from .check_vectorizer_trip_count import ALIGNMENTS, COUNTS


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/vectorizer-observable-outputs.json"
MAX_COUNT = max(COUNTS)
INPUT_SIZE, OUTPUT_SIZE = MAX_COUNT * 4 + 128, 96


def assembly(pairs):
    lines = [".text"]
    for i, pair in enumerate(pairs):
        for field in ("source", "after_driver"):
            name = f"{field}_{i}"
            body = bytes.fromhex(pair[field]["code"])
            # The generated sample accepts Windows register arguments and uses RBX.
            lines.extend((f".globl {name}", f".type {name}, @function", name + ":", "pushq %rbx", "subq $32, %rsp",
                          "movq %rdx, %r9", "movq %rdi, %rcx", "movq %rsi, %rdx", f"call .L{name}", "vzeroupper",
                          "addq $32, %rsp", "popq %rbx", "ret", f".size {name}, .-{name}", f".L{name}:",
                          ".byte " + ",".join(hex(b) for b in body)))
    lines.append('.section .note.GNU-stack,"",@progbits')
    return "\n".join(lines) + "\n"


def check():
    if platform.machine().lower() not in ("x86_64", "amd64") or " avx " not in Path("/proc/cpuinfo").read_text():
        raise RuntimeError("This check requires a Linux x86-64 AVX host")
    receipt = RECEIPT.read_bytes()
    digest = hashlib.sha256(receipt).hexdigest()
    if digest != "7a0d163a4e67e07f4973c6eec7b7d1b428184dfeb5304d5f0415460cf1139ad2":
        raise ValueError("Generated fixture differs from the audited native-code receipt")
    pairs = json.loads(receipt)["pairs"]
    totals, by_output, witnesses = Counter(), {}, []
    input_buffer, output_buffer = ctypes.create_string_buffer(INPUT_SIZE), ctypes.create_string_buffer(OUTPUT_SIZE)
    data_base, output_base = ctypes.addressof(input_buffer), ctypes.addressof(output_buffer)
    aligned, aligned_output = (data_base + 63) & -32, (output_base + 31) & -16
    with TemporaryDirectory() as directory:
        root = Path(directory)
        source, library = root / "fixtures.S", root / "fixtures.so"
        source.write_text(assembly(pairs))
        subprocess.run(["cc", "-shared", "-fPIC", "-o", library, source], check=True)
        code = ctypes.CDLL(str(library))
        for index, pair in enumerate(pairs):
            output = pair["output"]
            width = {"fill_bytes": 1, "fill_dwords": 4}.get(output)
            original, after = (getattr(code, f"{field}_{index}") for field in ("source", "after_driver"))
            for function in (original, after):
                function.argtypes = (ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p)
                function.restype = ctypes.c_uint64
            counts = by_output.setdefault(output, Counter())
            for alignment in ALIGNMENTS:
                pointer = aligned + alignment
                start = pointer - data_base
                words = [(0x80000000 + alignment + index + 0x1020305 * n) & 0xFFFFFFFF for n in range(MAX_COUNT)]
                initial = bytearray(b"\xa5" * INPUT_SIZE)
                if not width:
                    initial[start:start + 4 * MAX_COUNT] = pack(f"<{MAX_COUNT}I", *words)
                initial = bytes(initial)
                for count in COUNTS:
                    target = aligned_output + (0, 1, 4, 7)[(index + alignment + count) % 4]
                    offset = target - output_base
                    slot = bytearray(b"\x69" * OUTPUT_SIZE)
                    expected_return = words[count - 1] if output == "return_loaded_word" else count
                    if output == "exit_count":
                        slot[offset:offset + 8] = pack("<Q", count)
                    elif output in ("store_loaded_word", "reload_last_word"):
                        slot[offset:offset + 4] = pack("<I", words[count - 1])
                    expected_input = bytearray(initial)
                    expected_after = bytearray(initial)
                    if width:
                        value = (90).to_bytes(width, "little")
                        expected_input[start:start + width * count] = value * count
                        skipped = count & -8 if count > 8 else 0
                        expected_after[start + width * skipped:start + width * count] = value * (count - skipped)
                    states = []
                    for function in (original, after):
                        ctypes.memmove(data_base, initial, INPUT_SIZE)
                        ctypes.memset(output_base, 0x69, OUTPUT_SIZE)
                        returned = function(pointer, count, target)
                        state = (returned, input_buffer.raw, output_buffer.raw)
                        assert state[0] == expected_return and state[2] == slot, (index, count, alignment, returned)
                        states.append(state)
                    assert states[0][1] == expected_input and states[1][1] == expected_after, (index, count, alignment)
                    equal = states[0] == states[1]
                    assert equal == (not width or count <= 8)
                    counts["paired_executions"] += 1
                    counts["matching_full_states" if equal else "different_fill_buffers"] += 1
                    totals["paired_executions"] += 1
                    totals["matching_full_states" if equal else "different_fill_buffers"] += 1
                    if index % 4 == 0 and alignment == 0 and count in (8, 9, 16, 17) and width:
                        witnesses.append(dict(output=output, count=count, element_bytes=width,
                                              scalar_elements_written=count, translated_elements_written=count - skipped,
                                              omitted_initial_elements=skipped))
    return dict(receipt_sha256=digest, platform="Linux x86-64 AVX", source_fixtures=len(pairs), positive_counts=COUNTS,
                input_alignments_modulo_32=ALIGNMENTS, output_offsets_from_16_byte_alignment=[0, 1, 4, 7],
                compared=["return value", "whole input or fill buffer including canaries", "whole separate output buffer"],
                totals=totals, by_output=by_output, observed_fills=witnesses)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--out", type=Path)
    args = cli.parse_args()
    result = json.dumps(check(), indent=2) + "\n"
    if args.out:
        args.out.write_text(result)
    else:
        print(result, end="")
