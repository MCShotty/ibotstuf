"""Run the sixteen fixed conditional-move witnesses on a Linux x86-64 CPU."""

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


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/profiled-region-conversion.json"
STATUS = 0x8D5
MAX64 = (1 << 64) - 1
REGISTER_PAIRS = ((0, MAX64), (MAX64, 0), (1 << 63, 1), (0x1122334455667788, 0x8776655443322110))


def assembly(cases):
    rows = [".text"]
    assert [case["condition"] for case in cases] == list(range(16))
    for case in cases:
        condition = case["condition"]
        callee, caller, converted = (bytes.fromhex(case[key]) for key in ("callee", "caller", "converted"))
        offset = case["caller_offset"]
        assert callee == bytes((0x70 + condition, 4)) + bytes.fromhex("48 89 d0 90 c3")
        assert len(callee) <= offset < 0x100
        assert caller == bytes.fromhex("48 89 c8 e8") + struct.pack("<i", -offset - 8) + b"\xc3"
        # The fixed witness varies only in the condition of its first SETcc.
        prefix = bytes.fromhex("48 89 c8 48 8d 64 24 e8 48 89 1c 24 48 89 4c 24 08 0f")
        suffix = bytes.fromhex("44 24 11 80 44 24 11 00 0f 94 44 24 10 48 0f 44 c2 90 "
                               "48 8b 4c 24 08 48 8b 1c 24 48 8d 64 24 18 c3")
        assert converted == prefix + bytes((0x90 + condition,)) + suffix
        rows.extend((f".Lcallee_{condition}:", ".byte " + ",".join(map(hex, callee)),
                     f".org .Lcallee_{condition} + {offset}, 0x90"))
        for name, body in (("source", caller), ("converted", converted)):
            target = f".L{name}_{condition}"
            rows.extend((target + ":", ".byte " + ",".join(map(hex, body))))
        for name in ("source", "converted"):
            wrapper = f"{name}_{condition}"
            # SysV arguments are flags, the incoming RCX and RDX, and the pointer for returned flags.
            rows.extend((f".globl {wrapper}", f".type {wrapper}, @function", wrapper + ":", "pushq %rcx",
                         "movq %rsi, %rcx", "pushq %rdi", "popfq", f"call .L{wrapper}", "pushfq", "popq %r8",
                         "popq %rdi", "movq %r8, (%rdi)", "ret"))
    rows.append('.section .note.GNU-stack,"",@progbits')
    return "\n".join(rows) + "\n"


def check():
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise RuntimeError("This host check uses the Linux x86-64 calling convention")
    data = RECEIPT.read_bytes()
    cases = json.loads(data)["comparison"]["encoded_functions"]
    compared = changed = 0
    word = ctypes.c_uint64
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        source, library = directory / "witnesses.S", directory / "witnesses.so"
        source.write_text(assembly(cases))
        subprocess.run(["cc", "-shared", "-nostdlib", "-o", library, source], check=True)
        witnesses = ctypes.CDLL(str(library))
        for condition in range(16):
            original, converted = (getattr(witnesses, f"{name}_{condition}") for name in ("source", "converted"))
            for function in (original, converted):
                function.argtypes = (word, word, word, ctypes.POINTER(word))
                function.restype = word
            for carry, parity, aux, zero, sign, overflow in product((0, 1), repeat=6):
                initial = 2 | carry | parity << 2 | aux << 4 | zero << 6 | sign << 7 | overflow << 11
                tests = (overflow, carry, zero, carry or zero, sign, parity, sign != overflow, zero or sign != overflow)
                taken = bool(tests[condition // 2]) != bool(condition & 1)
                for rcx, rdx in REGISTER_PAIRS:
                    expected = rcx if taken else rdx
                    original_flags, converted_flags = word(), word()
                    assert original(initial, rcx, rdx, ctypes.byref(original_flags)) == expected
                    assert converted(initial, rcx, rdx, ctypes.byref(converted_flags)) == expected
                    assert original_flags.value & STATUS == initial & STATUS
                    difference = original_flags.value ^ converted_flags.value
                    assert difference & ~STATUS == 0
                    changed += bool(difference)
                    compared += 1
    assert compared == len(cases) * 64 * len(REGISTER_PAIRS)
    return dict(input_sha256=hashlib.sha256(data).hexdigest(), host="Linux x86_64", conditions=len(cases),
                arithmetic_flag_combinations=64, register_pairs=len(REGISTER_PAIRS),
                return_value_comparisons=compared, differing_return_status_flags=changed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    report = json.dumps(check(), indent=2) + "\n"
    if args.out:
        args.out.write_text(report)
    else:
        print(report, end="")
