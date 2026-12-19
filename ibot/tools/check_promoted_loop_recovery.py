"""Compare source and final promoted AVX loops for register, memory and floating-point state on hardware."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import capstone

from .check_promoted_fallback_image import TARGET_OFFSETS, byte_directive, run_fixture
from .check_profiled_scalar_image import require_avx_host


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/promoted-loop-recovery.json"
DRIVER = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct input {
    uint64_t entry, target, seed, trips;
    uint32_t mxcsr, pad, lanes[5][8];
};
struct result {
    uint64_t rax, rbx, rcx, rdx, r8, flags, stack;
    uint32_t mxcsr, pad, lanes[5][8];
};
extern void observe(const struct input *, struct result *);

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    uint64_t original = strtoull(argv[1], NULL, 0), translated = strtoull(argv[2], NULL, 0);
    const unsigned targets[] = {0x80, 0xb0, 0xe0}, counts[] = {1, 2, 9};
    struct input in = {0};
    for (unsigned t = 0; t < 3; ++t) {
        in.target = original + targets[t];
        for (unsigned n = 0; n < 3; ++n) {
            in.trips = counts[n];
            for (unsigned p = 0; p < 4; ++p) {
                in.seed = UINT64_C(0x9e3779b97f4a7c15) * p;
                in.mxcsr = 0x1f80 | (p << 13);
                for (unsigned r = 0; r < 5; ++r) {
                    for (unsigned lane = 0; lane < 8; ++lane) {
                        in.lanes[r][lane] = 0x3e800000 + (r << 18) + lane * 509 + p * 257;
                    }
                }
                struct result a = {0}, b = {0};
                in.entry = original;
                observe(&in, &a);
                in.entry = translated;
                observe(&in, &b);
                if (memcmp(&a, &b, sizeof(a)) || a.rcx != 1 + t || a.rbx != in.seed ||
                    a.rdx || a.r8 || a.stack || a.flags != 0x44) {
                    fprintf(stderr, "target %u trips %u rounding %u\n", t, counts[n], p);
                    return 1;
                }
            }
        }
    }
    return 0;
}
"""

ASSEMBLY = """
.text
.globl observe
observe:
    push %rbx
    push %r12
    push %r13
    push %r14
    sub $40, %rsp
    mov %rsp, %r14
    mov %rdi, %r13
    mov %rsi, %r12
    stmxcsr (%rsp)
    ldmxcsr 32(%r13)
    {load_vectors}
    mov 0(%r13), %r11
    mov 16(%r13), %rbx
    mov 24(%r13), %r8
    mov %rbx, %rcx
    mov %rbx, %rdx
    {operand}
    call *%r11
    pushfq
    pop %r11
    and $0x8d5, %r11
    mov %rax, 0(%r12)
    mov %rbx, 8(%r12)
    mov %rcx, 16(%r12)
    mov %rdx, 24(%r12)
    mov %r8, 32(%r12)
    mov %r11, 40(%r12)
    mov %rsp, %r11
    sub %r14, %r11
    mov %r11, 48(%r12)
    stmxcsr 56(%r12)
    {store_vectors}
    ldmxcsr (%rsp)
    vzeroupper
    add $40, %rsp
    pop %r14
    pop %r13
    pop %r12
    pop %rbx
    ret
.section .fixture,"ax",@progbits
{source}
.org 4096, 0xcc
{output}
.section .note.GNU-stack,"",@progbits
"""


def validate(row, encoding):
    source = bytes.fromhex(row["source_section"])
    caller = bytes.fromhex(row["source_bytes"])
    indirect = bytes.fromhex(row["call"])
    assert indirect in (bytes.fromhex("ffd0"), bytes.fromhex("ff5020"))
    scalar = caller[2 + len(indirect):-7]
    assert scalar.hex() in ("c5ea2ac8c5f259d1", "c5422ac8c4c13259f9")
    expected_head = b"\xeb\x00" + indirect + scalar + bytes.fromhex("4983e80175")
    assert caller == expected_head + bytes(((-(len(indirect) + len(scalar) + 6)) & 255, 0xc3))
    expected = bytearray(caller.ljust(0xf0, b"\xcc"))
    for mark, offset in enumerate(TARGET_OFFSETS, 1):
        expected[offset:offset + 8] = b"\xb9" + mark.to_bytes(4, "little") + b"\x31\xd2\xc3"
    assert source == expected
    output = bytes.fromhex(encoding["bytes"])
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    rows = {i.address: i for i in cs.disasm(output, encoding["base"] + row["translated_rva"])}
    assert 0 < len(output) <= 256 and sum(i.size for i in rows.values()) == len(output)
    assert [bytes(i.bytes) for i in rows.values() if i.mnemonic == "call"] == [indirect]
    assert [i.op_str for i in rows.values() if i.mnemonic == "sub"] == ["r8, 1"]
    assert [list((i.mnemonic, i.op_str)) for i in rows.values() if i.mnemonic.startswith("v")] == row["final_vector_instructions"]
    for i in rows.values():
        if i.mnemonic in ("je", "jne", "jmp"):
            assert i.operands[0].type == capstone.x86.X86_OP_IMM and i.operands[0].imm in rows
        else:
            assert i.mnemonic in ("nop", "mov", "movabs", "lea", "call", "cmp", "xor", "ret", "sub", "vcvtsi2ss", "vmovss", "vmulss")
    return source, output


def check(receipt):
    require_avx_host()
    data = receipt.read_bytes()
    rows = json.loads(data)["cases"]
    regs = (1, 2, 7, 9, 15)
    loads = "\n    ".join(f"vmovdqu {40 + 32 * i}(%r13), %ymm{r}" for i, r in enumerate(regs))
    stores = "\n    ".join(f"vmovdqu %ymm{r}, {64 + 32 * i}(%r12)" for i, r in enumerate(regs))
    totals, routes = Counter(), Counter()
    with TemporaryDirectory() as temp:
        path = Path(temp)
        (path / "driver.c").write_text(DRIVER)
        subprocess.run(["cc", "-O2", "-Wall", "-Werror", "-c", "driver.c", "-o", "driver.o"], cwd=path, check=True)
        for row in rows:
            for encoding in row["encodings"]:
                source, output = validate(row, encoding)
                base = encoding["base"]
                assert base in (0x140000000, 0x7F0000000000) and row["translated_rva"] - row["source_rva"] == 4096
                origin = base + row["source_rva"]
                operand = "mov 8(%r13), %rax" if row["call"] == "ffd0" else "lea -24(%r13), %rax"
                asm = ASSEMBLY.format(operand=operand, source=byte_directive(source), output=byte_directive(output),
                                      load_vectors=loads, store_vectors=stores)
                run_fixture(path, asm, origin, hex(origin), hex(origin + 4096))
                routes[row["route"]] += 36
                totals.update(matched_pairs=36, recovered_pairs=36 * int(row["scalar"]["inserted_recovery"]),
                              unmodified_scalar_pairs=36 * int(not row["scalar"]["inserted_recovery"]))
    return dict(receipt_sha256=hashlib.sha256(data).hexdigest(), platform="Linux x86-64 AVX", totals=dict(totals),
                by_route=dict(routes), trip_counts=[1, 2, 9], rounding_modes=4, targets=3, observed=[
                    "RAX, RBX, RCX, RDX, R8, six arithmetic flags and stack depth",
                    "all 256 bits of YMM1, YMM2, YMM7, YMM9 and YMM15 and the full MXCSR",
                ])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--receipt", type=Path, default=RECEIPT)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(check(args.receipt), indent=2) + "\n")
