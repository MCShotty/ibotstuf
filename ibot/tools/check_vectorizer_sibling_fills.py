"""Compare every byte written by the source and Intel's automatically selected fill loops."""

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

from .check_vectorizer_selected_outputs import ALIGNMENTS, DATA, ORACLE
from .check_vectorizer_sibling_selection import assembly, regions
from .check_vectorizer_trip_count import COUNTS
from .check_profiled_scalar_image import require_avx_host


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/vectorizer-sibling-fills.json"
FLOATS = (-0.0, -3.25, 1.875, 9.125)
MARKER = 0x6B


def inspect_fill(image, packed):
    parts = regions(image, False)
    entry = image["entry"]
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    body = tuple(decoder.disasm(bytes.fromhex(image["caller"]), entry))
    stores = [i for i in body if i.operands and i.operands[0].type == x86.X86_OP_MEM
              and i.operands[0].mem.base == x86.X86_REG_R8]
    assert len(stores) == 1
    store = stores[0]
    mem = store.operands[0]
    assert store.mnemonic in ("mov", "vmovss") and mem.size in (1, 4)
    assert (mem.mem.index, mem.mem.scale, mem.mem.disp) == (x86.X86_REG_RAX, mem.size, 0)
    guards = [i for i in body if i.mnemonic == "cmp" and i.op_str == "r10, 8"]
    assert len(guards) == int(packed)
    if packed:
        start = entry + image["block_offsets"][-1]
        loop = [i for i in body if i.address >= start]
        assert store.address < start and [i.mnemonic for i in loop[:3]] == ["add", "add", "cmp"]
        assert all(i.group(capstone.CS_GRP_JUMP) for i in loop[3:])
        assert all(op.type != x86.X86_OP_MEM for i in loop for op in i.operands)
    return parts


def check(receipt):
    require_avx_host()
    flags, *_ = (line.split() for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("flags"))
    if "fma" not in flags:
        raise RuntimeError("The signature loop requires x86 FMA3")
    data = receipt.read_bytes()
    record = json.loads(data)
    cases, integer = record["cases"], record["integer_fill_value"]
    totals, by_operation, examples = Counter(), {}, []
    with TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "loops.S").write_text(assembly(cases, inspect_fill))
        (root / "oracle.c").write_text(ORACLE)
        subprocess.run(["cc", "-shared", "-fPIC", "-O2", "-mfma", "-ffp-contract=off", "-Wall", "-Werror",
                        "-o", "loops.so", "loops.S", "oracle.c", "-lm"], cwd=root, check=True)
        native = ctypes.CDLL(str(root / "loops.so"))
        native.quotient_bits.argtypes, native.quotient_bits.restype = (ctypes.c_float,), ctypes.c_uint32
        ints = [int(struct.unpack("<f", struct.pack("<I", native.quotient_bits(v)))[0]) for v in DATA]
        inputs = ctypes.create_string_buffer(4 * max(COUNTS) + 128)
        first = ctypes.create_string_buffer(max(COUNTS) + 96)
        fills = ctypes.create_string_buffer(4 * max(COUNTS) + 128)
        exits, witness = ctypes.create_string_buffer(96), ctypes.create_string_buffer(32)
        for index, case in enumerate(cases):
            op = case["operation"]
            counts = by_operation.setdefault(op, Counter())
            calls = {name: getattr(native, f"{name}_{index}") for name in ("source", "returned")}
            for fn in calls.values():
                fn.argtypes = (ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
                fn.restype = ctypes.c_uint64
            for angle_index, alignment in enumerate(ALIGNMENTS):
                input_at = 32 + (alignment - ctypes.addressof(inputs)) % 32
                fill_at = 32 + (ALIGNMENTS[(angle_index + 2) % len(ALIGNMENTS)] - ctypes.addressof(fills)) % 32
                keys = [(7 * i + index + alignment) % len(DATA) for i in range(max(COUNTS))]
                src = bytearray(b"\xA5" * len(inputs))
                struct.pack_into(f"<{len(keys)}f", src, input_at, *(DATA[k] for k in keys))
                src = bytes(src)
                for count in COUNTS:
                    pos, slot = 24 + (count + alignment) % 11, 16 + (count + index) % 7
                    bits = struct.pack("<f", FLOATS[(count + index + alignment) % len(FLOATS)])
                    word = {"byte": bytes((integer & 255,)), "integer": struct.pack("<I", integer), "float": bits}[op]
                    width = len(word)
                    assert MARKER not in word
                    initial = bytearray(b"\xB6" * len(exits))
                    initial[slot + 16:slot + 20] = bits
                    struct.pack_into("<Q", initial, slot + 24, ctypes.addressof(fills) + fill_at)
                    expected_exits = initial.copy()
                    struct.pack_into("<I", expected_exits, slot, ints[keys[count - 1]] & 0xFFFFFFFF)
                    struct.pack_into("<Q", expected_exits, slot + 8, count)
                    expected_first = bytearray(b"\x69" * len(first))
                    expected_first[pos:pos + count] = bytes(ints[k] & 255 for k in keys[:count])
                    full = bytearray([MARKER]) * len(fills)
                    full[fill_at:fill_at + width * count] = word * count
                    buffers = {}
                    for name, fn in calls.items():
                        ctypes.memmove(inputs, src, len(src))
                        ctypes.memset(first, 0x69, len(first))
                        ctypes.memmove(exits, bytes(initial), len(initial))
                        ctypes.memset(fills, MARKER, len(fills))
                        result = fn(ctypes.addressof(inputs) + input_at, count, ctypes.addressof(first) + pos,
                                    ctypes.addressof(exits) + slot, witness)
                        assert result == count and inputs.raw == src and first.raw == expected_first and exits.raw == expected_exits
                        buffers[name] = fills.raw
                    assert buffers["source"] == full
                    untouched = count - count % 8 if case["lowered_heads"] and count > 8 else 0
                    after = full.copy()
                    after[fill_at:fill_at + width * untouched] = bytes((MARKER,)) * (untouched * width)
                    assert buffers["returned"] == after
                    differs = buffers["source"] != buffers["returned"]
                    assert differs == bool(untouched)
                    for acc in (totals, counts):
                        acc.update(paired_executions=1, matching_destination=int(not differs),
                                   different_destination=int(differs), unwritten_elements=untouched)
                    if differs and angle_index == 0 and not case["signature_taken_exit"] and not case["fill_taken_exit"] and count in (9, 16, 17):
                        actual = buffers["returned"][fill_at:fill_at + width * count]
                        written = [i for i in range(count) if actual[i * width:(i + 1) * width] == word]
                        examples.append(dict(operation=op, count=count, source_writes=count, returned_writes=written))
    return dict(receipt_sha256=hashlib.sha256(data).hexdigest(), platform="Linux x86-64 AVX and FMA3", totals=dict(totals),
                by_operation={op: dict(v) for op, v in by_operation.items()}, examples=examples, positive_counts=COUNTS,
                input_and_destination_alignments_mod_32=ALIGNMENTS, float_seeds=FLOATS,
                compared=["entire fill destination including surrounding bytes", "entire input",
                          "all first-loop output bytes", "separate integer and count results and surrounding bytes"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--receipt", type=Path, default=RECEIPT)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(check(args.receipt), indent=2) + "\n")
