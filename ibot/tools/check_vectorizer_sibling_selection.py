"""Execute both loops, check all writes, and observe the width of the final data load."""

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
from capstone import x86_const as x86

from .check_profiled_scalar_image import require_avx_host
from .check_promoted_fallback_image import byte_directive
from .check_vectorizer_selected_outputs import ALIGNMENTS, DATA, ORACLE
from .check_vectorizer_trip_count import COUNTS


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/vectorizer-sibling-selection.json"


def regions(image, expect_packed):
    entry, leaf, literal = (image[k] for k in ("entry", "helper_address", "literal_address"))
    caller, helper = (bytes.fromhex(image[k]) for k in ("caller", "helper"))
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    body, loads = list(decoder.disasm(caller, entry)), list(decoder.disasm(helper, leaf))
    assert sum(i.size for i in body) == len(caller) and sum(i.size for i in loads) == len(helper)
    assert len(loads) == 17 and loads[-1].mnemonic == "ret"
    for ins in loads[:-1]:
        register, source = ins.operands
        assert ins.mnemonic == "mov" and register.reg == x86.X86_REG_R8 and source.size == 8
        assert source.mem.base == x86.X86_REG_RIP and ins.address + ins.size + source.mem.disp == literal
    assert [i.operands[0].imm for i in body if i.mnemonic == "call"] == [leaf] * 3
    positions = {i.address for i in body}
    for ins in body:
        if ins.group(capstone.CS_GRP_JUMP):
            assert ins.operands[0].type == x86.X86_OP_IMM and ins.operands[0].imm in positions
    vector_reads = [i for i in body if i.mnemonic == "vmovdqu"]
    assert len(vector_reads) == int(expect_packed)
    if expect_packed:
        destination, source = vector_reads[0].operands
        assert destination.reg == x86.X86_REG_YMM0 and source.size == 32
        assert (source.mem.base, source.mem.index, source.mem.scale, source.mem.disp) == (
            x86.X86_REG_RBX, x86.X86_REG_RAX, 4, 0)
        assert any(i.mnemonic == "cmp" and i.op_str == "r10, 8" for i in body)
    parts = sorted(((entry, "entry", caller), (leaf, "helper", helper), (literal, "literal", struct.pack("<2f", 1.75, -0.25))))
    assert all(start + len(code) <= following[0] for (start, _, code), following in zip(parts, parts[1:]))
    return parts


def assembly(cases, inspect_regions=regions):
    lines = [".text"]
    for index, case in enumerate(cases):
        for version in ("source", "returned"):
            name = f"{version}_{index}"
            lines.extend((f".globl {name}", f".type {name}, @function", name + ":", "push %rbx", "push %r12",
                          "sub $40, %rsp", "mov %r8, %r12", "mov %rcx, %r9", "mov %rdx, %r8", "mov %rsi, %rdx",
                          "mov %rdi, %rcx", f"call .L{name}_entry", "vmovdqu %ymm0, (%r12)", "vzeroupper",
                          "add $40, %rsp", "pop %r12", "pop %rbx", "ret", f".size {name}, .-{name}",
                          ".balign 32", f".L{name}_base:"))
            for offset, label, code in inspect_regions(case[version], version == "returned" and bool(case["lowered_heads"])):
                lines.extend((f".org .L{name}_base+{offset}, 0xcc", f".L{name}_{label}:", byte_directive(code)))
    return "\n".join((*lines, '.section .note.GNU-stack,"",@progbits', ""))


def check(receipt):
    require_avx_host()
    cpu_flags, *_ = (line.split() for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("flags"))
    if "fma" not in cpu_flags:
        raise RuntimeError("The signature loop requires x86 FMA3")
    data = receipt.read_bytes()
    cases = json.loads(data)["cases"]
    totals, by_mode = Counter(), Counter()
    with TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "loops.S").write_text(assembly(cases))
        (root / "oracle.c").write_text(ORACLE)
        subprocess.run(["cc", "-shared", "-fPIC", "-O2", "-mfma", "-ffp-contract=off", "-Wall", "-Werror",
                        "-o", "loops.so", "loops.S", "oracle.c", "-lm"], cwd=root, check=True)
        native = ctypes.CDLL(str(root / "loops.so"))
        native.quotient_bits.argtypes, native.quotient_bits.restype = (ctypes.c_float,), ctypes.c_uint32
        ints = [int(struct.unpack("<f", struct.pack("<I", native.quotient_bits(v)))[0]) for v in DATA]
        inputs = ctypes.create_string_buffer(4 * max(COUNTS) + 128)
        outputs = ctypes.create_string_buffer(max(COUNTS) + 96)
        exits = ctypes.create_string_buffer(64)
        witness = ctypes.create_string_buffer(64)
        for index, case in enumerate(cases):
            calls = {name: getattr(native, f"{name}_{index}") for name in ("source", "returned")}
            for call in calls.values():
                call.argtypes = (ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
                call.restype = ctypes.c_uint64
            for alignment in ALIGNMENTS:
                start = 32 + (alignment - ctypes.addressof(inputs)) % 32
                keys = [(7 * i + index + alignment) % len(DATA) for i in range(max(COUNTS))]
                samples = [DATA[k] for k in keys]
                source = bytearray(b"\xA5" * len(inputs))
                struct.pack_into(f"<{len(samples)}f", source, start, *samples)
                source = bytes(source)
                for count in COUNTS:
                    pos, slot = 24 + (count + alignment) % 11, 16 + (index + count) % 7
                    expected = bytearray(b"\x69" * len(outputs))
                    expected[pos:pos + count] = bytes(ints[k] & 255 for k in keys[:count])
                    exit_data = bytearray(b"\xB6" * len(exits))
                    struct.pack_into("<I", exit_data, slot, ints[keys[count - 1]] & 0xFFFFFFFF)
                    struct.pack_into("<Q", exit_data, slot + 8, count)
                    if case["mode"] == "live_last_load":
                        struct.pack_into("<f", exit_data, slot + 16, samples[count - 1])
                    packed_witness = bool(case["lowered_heads"]) and count > 8 and count % 8 == 0
                    for version, call in calls.items():
                        ctypes.memmove(inputs, source, len(inputs))
                        ctypes.memset(outputs, 0x69, len(outputs))
                        ctypes.memset(exits, 0xB6, len(exits))
                        ctypes.memset(witness, 0x53, len(witness))
                        result = call(ctypes.addressof(inputs) + start, count, ctypes.addressof(outputs) + pos,
                                      ctypes.addressof(exits) + slot, ctypes.addressof(witness) + 16)
                        lanes = samples[count - 8:count] if version == "returned" and packed_witness else [
                            samples[count - 1], 0, 0, 0, 0, 0, 0, 0]
                        assert result == count and inputs.raw == source and outputs.raw == expected and exits.raw == exit_data, (
                            index, alignment, count, version)
                        assert witness.raw == b"\x53" * 16 + struct.pack("<8f", *lanes) + b"\x53" * 16
                    by_mode[case["mode"]] += 1
                    totals.update(paired_executions=1, packed_final_loads=int(packed_witness))
    return dict(receipt_sha256=hashlib.sha256(data).hexdigest(), platform="Linux x86-64 AVX and FMA3", totals=dict(totals),
                by_mode=dict(by_mode), positive_counts=COUNTS, input_alignments_mod_32=ALIGNMENTS,
                compared=["returned iteration count", "unchanged input", "every first-loop output byte",
                          "first-loop final integer and second-loop final count", "observable final float when requested",
                          "all eight final YMM0 lanes", "surrounding bytes of every buffer"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--receipt", type=Path, default=RECEIPT)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(check(args.receipt), indent=2) + "\n")
