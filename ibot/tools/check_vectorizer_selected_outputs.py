"""Execute the selected scalar callers and compare their full buffers to an independent FMA reference."""

import argparse
from collections import Counter
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone

from .check_profiled_scalar_image import require_avx_host
from .check_promoted_fallback_image import byte_directive
from .check_vectorizer_trip_count import COUNTS


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/vectorizer-selected-outputs.json"
ALIGNMENTS = (0, 1, 4, 12, 28)
DATA = (-2.25, -1.875, -1.625, -1.25, -1.0, -0.625, -0.25, 0.375, 0.625, 0.875, 1, 1.125, 1.625, 1.875, 2.25)
ORACLE = """
#include <math.h>
#include <stdint.h>
#include <string.h>

uint32_t quotient_bits(float input) {
    float square = input * input;
    float sum = fmaf(square, input, square);
    float product = fmaf(sum - input, sum, square);
    float result = (product * sum + product) / square;
    uint32_t bits;
    memcpy(&bits, &result, sizeof(bits));
    return bits;
}
"""


def regions(image, load, output):
    entry, leaf, literal = (image[k] for k in ("entry", "helper_address", "literal_address"))
    caller, helper = (bytes.fromhex(image[k]) for k in ("caller", "helper"))
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    scalar = tuple(decoder.disasm(caller, entry))
    loads = tuple(decoder.disasm(helper, leaf))
    assert sum(i.size for i in scalar) == len(caller) and sum(i.size for i in loads) == len(helper)
    assert len(loads) == 17 and loads[-1].mnemonic == "ret"
    helpers = {"MOV64rm": (("mov", "r8"),), "VMOVSSrm": (("vmovss", "xmm0"),),
               "mixed integer and scalar float": (("mov", "rcx"), ("mov", "rdx"), ("vmovss", "xmm0"))}
    forms = helpers[load]
    for index, i in enumerate(loads[:-1]):
        assert (i.mnemonic, i.reg_name(i.operands[0].reg)) == forms[index % len(forms)]
        memory = i.operands[1]
        assert memory.type == capstone.x86.X86_OP_MEM and memory.mem.base == capstone.x86.X86_REG_RIP
        assert i.address + i.size + memory.mem.disp == literal
    assert [i.operands[0].imm for i in scalar if i.mnemonic == "call"] == [leaf] * 3
    positions = {i.address for i in scalar}
    for i in scalar:
        if i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].type == capstone.x86.X86_OP_IMM and i.operands[0].imm in positions
    stores = [i.operands[0] for i in scalar if i.operands and i.operands[0].type == capstone.x86.X86_OP_MEM]
    assert [(op.mem.base, op.size) for op in stores] == [
        (capstone.x86.X86_REG_RDI, 1), (capstone.x86.X86_REG_R9, 8 if output == "iteration_count" else 4)]
    assert scalar[-1].mnemonic == "ret"
    return sorted(((entry, "entry", caller), (leaf, "helper", helper), (literal, "literal", struct.pack("<2f", 1.75, -0.25))))


def assembly(cases):
    lines = [".text"]
    for index, case in enumerate(cases):
        for field in ("source", "returned"):
            name = f"{field}_{index}"
            lines.extend((f".globl {name}", f".type {name}, @function", name + ":", "push %rbx", "sub $32, %rsp",
                          "mov %rcx, %r9", "mov %rdx, %r8", "mov %rsi, %rdx", "mov %rdi, %rcx",
                          f"call .L{name}_entry", "vzeroupper", "add $32, %rsp", "pop %rbx", "ret",
                          f".size {name}, .-{name}", ".balign 32", f".L{name}_base:"))
            for offset, label, code in regions(case[field], case["source_helper_load"], case["output"]):
                lines.extend((f".org .L{name}_base+{offset}, 0xcc", f".L{name}_{label}:", byte_directive(code)))
    return "\n".join((*lines, '.section .note.GNU-stack,"",@progbits', ""))


def check(receipt):
    require_avx_host()
    flags, *_ = (line.split() for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("flags"))
    if "fma" not in flags:
        raise RuntimeError("The selected callers use FMA3")
    data = receipt.read_bytes()
    recorded = json.loads(data)
    cases = [c for c in recorded["cases"] if c["driver_returned"]]
    total = recorded["totals"]
    assert cases and len(cases) == total.get("scalar_returns", total.get("normal_returns"))
    totals = Counter()
    with TemporaryDirectory() as temporary:
        path = Path(temporary)
        (path / "programs.S").write_text(assembly(cases))
        (path / "oracle.c").write_text(ORACLE)
        subprocess.run(["cc", "-shared", "-fPIC", "-O2", "-mfma", "-ffp-contract=off", "-Wall", "-Werror",
                        "-o", "programs.so", "programs.S", "oracle.c", "-lm"], cwd=path, check=True)
        native = ctypes.CDLL(str(path / "programs.so"))
        native.quotient_bits.argtypes, native.quotient_bits.restype = (ctypes.c_float,), ctypes.c_uint32
        quotient = [native.quotient_bits(value) for value in DATA]
        floats = [struct.unpack("<f", struct.pack("<I", word))[0] for word in quotient]
        ints = [int(value) for value in floats]
        assert len(set(ints)) >= 8 and min(ints) < 0 < 255 < max(ints) and any(i != f for i, f in zip(ints, floats))
        inputs = ctypes.create_string_buffer(max(COUNTS) * 4 + 128)
        outputs = ctypes.create_string_buffer(max(COUNTS) + 96)
        last = ctypes.create_string_buffer(64)
        for index, case in enumerate(cases):
            functions = [getattr(native, f"{which}_{index}") for which in ("source", "returned")]
            for fn in functions:
                fn.argtypes = (ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p)
                fn.restype = ctypes.c_uint64
            for alignment in ALIGNMENTS:
                start = 32 + ((alignment - ctypes.addressof(inputs)) % 32)
                samples = [(7 * n + index + alignment) % len(DATA) for n in range(max(COUNTS))]
                initial = bytearray(b"\xA5" * len(inputs))
                initial[start:start + 4 * len(samples)] = struct.pack(f"<{len(samples)}f", *(DATA[n] for n in samples))
                initial = bytes(initial)
                for count in COUNTS:
                    offset, slot = 24 + (index + count + alignment) % 11, 16 + (count + alignment) % 7
                    expected = bytearray(b"\x69" * len(outputs))
                    expected[offset:offset + count] = bytes(ints[n] & 255 for n in samples[:count])
                    exit_word = bytearray(b"\xB6" * len(last))
                    sample = samples[count - 1]
                    if case["output"] == "iteration_count":
                        struct.pack_into("<Q", exit_word, slot, count)
                    else:
                        result = {"last_integer": ints[sample] & 0xFFFFFFFF, "last_float": quotient[sample]}[case["output"]]
                        struct.pack_into("<I", exit_word, slot, result)
                    for fn in functions:
                        ctypes.memmove(inputs, initial, len(initial))
                        ctypes.memset(outputs, 0x69, len(outputs))
                        ctypes.memset(last, 0xB6, len(last))
                        returned = fn(ctypes.addressof(inputs) + start, count,
                                      ctypes.addressof(outputs) + offset, ctypes.addressof(last) + slot)
                        assert returned == count and inputs.raw == initial and outputs.raw == expected and last.raw == exit_word, (
                            index, case["output"], count, alignment, fn.__name__)
                    totals[case["output"]] += 1
    exit_size = "four"
    if "iteration_count" in totals:
        exit_size = "eight" if len(totals) == 1 else "four- and eight"
    return dict(receipt_sha256=hashlib.sha256(data).hexdigest(), platform="Linux x86-64 AVX and FMA3",
                source_returned_pairs=sum(totals.values()), by_exit=dict(totals), trip_counts=COUNTS,
                input_alignments_mod_32=ALIGNMENTS, source_values=DATA,
                compared=["returned iteration count", "entire input", "all output bytes and surrounding canaries",
                          f"separate {exit_size}-byte exit result and surrounding canaries"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--receipt", type=Path, default=RECEIPT)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(check(args.receipt), indent=2) + "\n")
