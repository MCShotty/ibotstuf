"""Run saved promotion images on x86-64 and distinguish inlining from fallback on hardware."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import platform
import subprocess
from tempfile import TemporaryDirectory

import capstone


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/promoted-fallback-image.json"
FORMS = {
    "ffd0": "mov %rsi, %rax",
    "41ffd2": "mov %rsi, %r10",
    "ff5020": "lea -32(%rsp), %rax",
    "ff9090000000": "lea -144(%rsp), %rax",
}
TARGET_OFFSETS = (0x80, 0xB0, 0xE0)
DRIVER = r"""
#include <stdint.h>
#include <stdlib.h>

struct state { uint64_t rax, rbx, rcx, rdx, flags, stack_delta; };
extern void observe(uint64_t entry, uint64_t target, uint64_t seed, struct state *out);

int main(int argc, char **argv) {
    if (argc != 5) return 2;
    uint64_t source = strtoull(argv[1], NULL, 0), output = strtoull(argv[2], NULL, 0);
    unsigned selected = strtoul(argv[3], NULL, 0), delta = strtoul(argv[4], NULL, 0);
    const unsigned offsets[] = {0x80, 0xb0, 0xe0};
    for (unsigned i = 0; i < 3; ++i) {
        for (unsigned pattern = 0; pattern < 8; ++pattern) {
            uint64_t seed = UINT64_C(0x9e3779b97f4a7c15) * pattern;
            struct state a, b;
            observe(source, source + offsets[i], seed, &a);
            observe(output, source + offsets[i], seed, &b);
            unsigned original_mark = i + 1 + delta;
            unsigned translated_mark = (selected & (1U << i)) ? i + 1 : original_mark;
            if (a.rcx != original_mark || b.rcx != translated_mark) return 10 + i;
            if (a.rax != b.rax || a.rbx != seed || b.rbx != seed || a.rdx || b.rdx) return 20 + i;
            if (a.stack_delta || b.stack_delta || (a.flags & 0x8c5) != 0x44 ||
                (b.flags & 0x8c5) != (a.flags & 0x8c5)) return 30 + i;
        }
    }
    return 0;
}
"""

WRAPPER = """
.text
.globl observe
observe:
    push %rbx
    push %r12
    push %r13
    sub $32, %rsp
    mov %rcx, %r12
    mov %rsp, %r13
    mov %rdi, %r11
    mov %rdx, %rbx
    mov %rdx, %rax
    mov %rdx, %r10
    mov %rdx, %rcx
    mov %rsi, (%rsp)
    {operand}
    test %rbx, %rbx
    call *%r11
    pushfq
    pop %r11
    mov %rax, 0(%r12)
    mov %rbx, 8(%r12)
    mov %rcx, 16(%r12)
    mov %rdx, 24(%r12)
    mov %r11, 32(%r12)
    mov %rsp, %r11
    sub %r13, %r11
    mov %r11, 40(%r12)
    add $32, %rsp
    pop %r13
    pop %r12
    pop %rbx
    ret
.section .fixture,"ax",@progbits
{source}
.org {distance}, 0xcc
{output}
.section .note.GNU-stack,"",@progbits
"""


def byte_directive(data):
    return ".byte " + ",".join(f"0x{b:02x}" for b in data)


def run_fixture(path, assembly, origin, *args):
    (path / "fixture.S").write_text(assembly)
    subprocess.run(["cc", "-no-pie", f"-Wl,--section-start=.fixture={origin:#x}", "driver.o", "fixture.S",
                    "-o", "case"], cwd=path, check=True)
    subprocess.run([path / "case", *args], cwd=path, check=True)


def validate(row, encoding):
    source, output = (bytes.fromhex(raw) for raw in (row["source_section"], encoding["bytes"]))
    call = bytes.fromhex(row["source_call"])
    operand = FORMS[call.hex()]
    expected = bytearray((b"\x90\xeb\x00" + call + b"\xc3").ljust(0xF0, b"\xcc"))
    for mark, off in enumerate(TARGET_OFFSETS, 1):
        expected[off:off + 8] = b"\xb9" + mark.to_bytes(4, "little") + b"\x31\xd2\xc3"
    assert source == expected
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    begin = encoding["base"] + row["translated_rva"]
    insns = {inst.address: inst for inst in cs.disasm(output, begin)}
    assert insns and sum(i.size for i in insns.values()) == len(output) <= 256
    assert [bytes(i.bytes) for i in insns.values() if i.mnemonic == "call"] == [call]
    found = []
    for inst in insns.values():
        if inst.mnemonic in ("jmp", "je", "jne"):
            assert inst.operands[0].type == capstone.x86.X86_OP_IMM and inst.operands[0].imm in insns
        elif inst.mnemonic == "lea":
            mem = inst.operands[1].mem
            assert row["route"] == "static_pe" and mem.base == capstone.x86.X86_REG_RIP and not mem.index
            found.append(inst.address + inst.size + mem.disp - encoding["base"])
        elif inst.mnemonic == "movabs":
            assert row["route"] == "runtime" and inst.operands[1].type == capstone.x86.X86_OP_IMM
            found.append(inst.operands[1].imm - encoding["base"])
        elif inst.mnemonic == "mov":
            assert inst.op_str in ("ecx, 1", "ecx, 2")
        elif inst.mnemonic == "xor":
            assert inst.op_str == "edx, edx"
        else:
            assert inst.mnemonic in ("cmp", "call", "ret", "nop")
    assert sorted(found) == row["selected"]
    return source, output, operand


def exercise(path, row, encoding):
    source, output, operand = validate(row, encoding)
    base = encoding["base"]
    origin = base + row["source_rva"]
    rva_gap = row["translated_rva"] - row["source_rva"]
    assert rva_gap == 4096 and base in (0x140000000, 0x7F0000000000)
    selected = sum(1 << TARGET_OFFSETS.index(rva - row["source_rva"]) for rva in row["selected"])
    for delta in (0, 64):
        leaves = bytearray(source)
        for off in TARGET_OFFSETS:
            leaves[off + 1] += delta
        asm = WRAPPER.format(operand=operand, source=byte_directive(leaves), distance=rva_gap,
                             output=byte_directive(output))
        run_fixture(path, asm, origin, hex(origin), hex(origin + rva_gap), str(selected), str(delta))


def check(receipt):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise RuntimeError("The hardware witness requires a Linux x86-64 host")
    data = receipt.read_bytes()
    rows = json.loads(data)["cases"]
    totals, routes = Counter(), Counter()
    with TemporaryDirectory() as scratch:
        path = Path(scratch)
        (path / "driver.c").write_text(DRIVER)
        subprocess.run(["cc", "-O2", "-Wall", "-Werror", "-c", "driver.c", "-o", "driver.o"], cwd=path, check=True)
        for row in rows:
            for encoding in row["encodings"]:
                exercise(path, row, encoding)
                routes[row["route"]] += 1
                totals.update(unmodified_pairs=24, changed_leaf_pairs=24,
                              changed_leaf_inline_responses=8 * len(row["selected"]),
                              changed_leaf_fallback_responses=8 * (3 - len(row["selected"])))
    return dict(receipt_sha256=hashlib.sha256(data).hexdigest(), platform="Linux x86-64",
                routes_and_base_combinations=dict(routes), totals=dict(totals), observed=[
                    "original and translated RAX, RBX, RCX, RDX, carry, parity, zero, sign, overflow and stack depth",
                    "each original leaf marker independently identifies its target; all three increase by 64 in the path control",
                    "same emitted instruction bytes linked at the same two addresses as the Intel writer receipt",
                ])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--receipt", type=Path, default=RECEIPT)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(check(args.receipt), indent=2) + "\n")
