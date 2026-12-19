"""Follow an existing integer entry guard through packed helper publication and final caller layout."""

import argparse
from collections import Counter
import ctypes
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile

from .audit_intel_branch_fixup import BranchFixupProbe
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_branched_output import INPUTS, ORACLE, RETURNED, SOURCE, build
from .audit_intel_vectorizer_float_execution import PACKED, SCALAR, ArithmeticArms
from .audit_intel_x86_emission import EmissionProbe
from .check_profiled_scalar_image import require_avx_host
from .check_promoted_fallback_image import byte_directive


class EntryGuard(ArithmeticArms):
    branch_location = 0xec

    def prepare_signature_graph(self, edges, incoming):
        return super().prepare_signature_graph(((3, 1), *edges[1:]), (*incoming[:3], (0, 2)))

    def guard_rows(self):
        return (Row(f"CMP{self.bits}ri8", 0xe8, ((REGISTER, self.register_ids[self.operand]), (IMMEDIATE, 0))),)

    def write_signature(self, owner, blocks, symbol, mode, taken_exit, edges):
        # The original entry now has a direct edge to RET. Its other edge
        # reaches the preheader that initializes the count and data pointers.
        edges = ((3, 1), *edges[1:])
        rows = list(self.signature_blocks(blocks, symbol, mode, taken_exit, edges))
        target, = self.get(blocks[3] + 0x70, "Q")
        rows[0] = (self.row("XOR32rr", 0xe0, "EAX", "EAX", "EAX"),
                   *self.guard_rows(),
                   Row("JCC_1", self.branch_location, ((SYMBOL, self.symbolic_reference(target, 0)), (IMMEDIATE, self.guard_condition))))
        self.write_profiled_blocks(owner, blocks, rows, edges, {2})
        entered = 40_000 - self.skipped_count
        self.put(blocks[1] + 0x98, "Q", entered)
        counts = ((self.skipped_count, entered), (entered,), tuple(120_000 - entered if j == 2 else entered for j in edges[2]))
        for block, weights in zip(blocks[:3], counts, strict=True):
            base, = self.get(block + 0x38, "Q")
            for i, count in enumerate(weights):
                self.put(base + i * 16, "2Q", count, 0)


def check_entry(decoder, case, section, origin, operand, cc):
    image = case[section]
    rows = tuple(decoder.disasm(bytes.fromhex(image["code"]), origin))
    zero, compare, branch, next_row = rows[:4]
    assert zero.mnemonic == "xor" and zero.op_str == "eax, eax"
    assert compare.mnemonic == "cmp" and compare.op_str == f"{operand.lower()}, 0"
    assert branch.mnemonic == {4: "je", 14: "jle"}[cc]
    target = branch.operands[0].imm
    assert target == origin + image["offsets"][3] and next(r for r in rows if r.address == target).mnemonic == "ret"
    assert next_row.address == origin + image["offsets"][1] == branch.address + branch.size
    return dict(compare=compare.bytes.hex(), branch=branch.bytes.hex(), bypass_target=target - origin,
                entered_at=next_row.address - origin)


def skipped(value, bits, condition):
    value &= (1 << bits) - 1
    return value == 0 or (condition == 14 and value >= 1 << (bits - 1))


def input_cases(case):
    normal = (1, 7, 8, 9, 15, 16, 17, 32, 33)
    special = (0, 1, 0x80000000, 0xffffffff, 0x100000000, 1 << 63, (1 << 64) - 1)
    by_count = case["input"] == "count"
    pairs = ((n, 0) for n in dict.fromkeys((*normal, *special))) if by_count else product((0, *normal), special)
    for length, other in pairs:
        bypass = skipped(length if by_count else other, case["bits"], case["guard_condition"])
        if bypass or length in normal:
            yield length, other, bypass


def assembly(cases):
    lines = [".text"]
    for i, case in enumerate(cases):
        label = f".Lguard{i}"
        for section in ("source", "returned"):
            fn = f"{section}_{i}"
            lines.extend((f".globl {fn}", f"{fn}:", "push %rbx", "sub $48,%rsp", "stmxcsr 32(%rsp)",
                          "movl $0x1f80,36(%rsp)", "ldmxcsr 36(%rsp)", "vzeroall", "mov %rcx,%r9",
                          "mov %rdx,%r8", "mov %rsi,%rdx", "mov %rdi,%rcx", f"call {label}_{section}",
                          "ldmxcsr 32(%rsp)", "vzeroupper", "add $48,%rsp", "pop %rbx", "ret"))
        lines.extend((".balign 32", f"{label}:", ".float 1.5"))
        for offset, name, code in ((SCALAR, "scalar_helper", case["scalar_helper"]),
                                   (PACKED, "packed_helper", case["packed_helper"]),
                                   (SOURCE, "source", case["source"]["code"]), (RETURNED, "returned", case["returned"]["code"])):
            lines.extend((f".org {label}+{offset},0xcc", f"{label}_{name}:", byte_directive(bytes.fromhex(code))))
    return "\n".join((*lines, '.section .note.GNU-stack,"",@progbits', ""))


def execute(cases, inputs=input_cases):
    require_avx_host()
    assert {"avx2", "fma"} <= set(Path("/proc/cpuinfo").read_text().split())
    numbers = tuple(INPUTS[i % len(INPUTS)] for i in range(40))
    totals = Counter()
    with TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "loops.S").write_text(assembly(cases))
        (path / "oracle.c").write_text(ORACLE)
        subprocess.run(["cc", "-O2", "-shared", "-fPIC", "-mfma", "-ffp-contract=off", "-o", "loops.so",
                        "loops.S", "oracle.c", "-lm"], cwd=path, check=True)
        lib = ctypes.CDLL(str(path / "loops.so"))
        lib.reference_byte.argtypes, lib.reference_byte.restype = [ctypes.c_float] * 2, ctypes.c_uint8
        expected = bytes(lib.reference_byte(v, v) for v in numbers)
        for i, case in enumerate(cases):
            counts = Counter()
            for section in ("source", "returned"):
                fn = getattr(lib, f"{section}_{i}")
                fn.argtypes, fn.restype = (ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64), ctypes.c_uint64
                for alignment, fill in ((0, 0xa5), (1, 0x5a)):
                    source, dest = ctypes.create_string_buffer(256), ctypes.create_string_buffer(112)
                    src = 32 + (-ctypes.addressof(source)) % 32 + alignment
                    dst = 32 + (-ctypes.addressof(dest)) % 32 + alignment
                    initial = bytearray([0xc7]) * len(source)
                    struct.pack_into(f"<{len(numbers)}f", initial, src, *numbers)
                    ctypes.memmove(source, bytes(initial), len(initial))
                    for length, other, bypass in inputs(case):
                        ctypes.memset(dest, fill, len(dest))
                        answer = fn(ctypes.addressof(source) + src, length, ctypes.addressof(dest) + dst, other)
                        want = bytearray([fill]) * len(dest)
                        if not bypass:
                            assert 1 <= length <= len(numbers)
                            first = length // 8 * 8 if section == "returned" and length > 8 else 0
                            want[dst + first:dst + length] = expected[first:length]
                        assert answer == (0 if bypass else length) and dest.raw == want and source.raw == initial
                        counts.update(executions=1, bypassed=bypass, entered=not bypass, zero_length=length == 0,
                                      high_word_bypass=bypass and (length if case["input"] == "count" else other) >> 32 != 0,
                                      entered_packed_loop=section == "returned" and not bypass and length > 8)
            totals.update(counts)
            case["hardware"] = dict(counts)
    return dict(totals)


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    before, after = EntryGuard(image), EntryGuard(image)
    encoder, writer = EmissionProbe(image), BranchFixupProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    cases, primary = [], {}
    for (bits, which, operand), cc, frequency in product(
            ((32, "count", "EDX"), (64, "count", "RDX"), (32, "fourth_argument", "R9D"),
             (64, "fourth_argument", "R9")), (4, 14), (4_000, 39_999)):
        for p in (before, after):
            p.bits, p.operand, p.guard_condition, p.skipped_count = bits, operand, cc, frequency
        case = build(before, after, encoder, writer, decoder, "overwritten", 2, 4, True)
        case.update(bits=bits, input=which, compare_register=operand, guard_condition=cc, profiled_bypasses=frequency)
        case["entry_guards"] = [check_entry(decoder, case, section, address, operand, cc)
                                for section, address in (("source", SOURCE), ("returned", RETURNED))]
        assert case["entry_guards"][0]["compare"] == case["entry_guards"][1]["compare"]
        key = operand, cc
        outputs = case["source"]["code"], case["returned"]["code"], case["packed_helper"]
        assert primary.setdefault(key, outputs) == outputs
        cases.append(case)
    return dict(sha256=REFERENCE_SHA256, published_helpers=len(cases), redirected_calls=3 * len(cases),
                profiled_entries=40_000, profiled_bypasses=[4_000, 39_999], totals=execute(cases), cases=cases,
                scope=["ordinary decoded caller entry with a bypass to the existing return, using the existing three-call loop",
                       "source and full Intel-transformed callers, helper publication, branch repair and final x86 encodings",
                       "the entry guard remains scalar; the inner helper has the previously verified floating-point branch"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
