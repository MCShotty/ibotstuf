"""Run the saved x64 layout witnesses on a Linux x86-64 CPU and check their return values."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
from tempfile import TemporaryDirectory

import capstone


EVIDENCE = Path(__file__).resolve().parents[1] / "evidence" / "intel-1.0.10072.1125"
REPORTS = ("secondary-entry-layout.json", "secondary-entry-layout-threshold.json")
C_DRIVER = """
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

typedef uint64_t Leaf(uint64_t, uint64_t, uint64_t, uint64_t);
DECLARATIONS
static const struct {
    Leaf *source, *output;
    unsigned expected[2];
} entries[] = {ENTRIES};

int main(void) {
    size_t checks = 0;
    for (size_t i = 0; i < sizeof(entries) / sizeof(entries[0]); ++i) {
        for (unsigned pattern = 0; pattern < 32; ++pattern) {
            uint64_t seed = UINT64_C(0x9e3779b97f4a7c15) * pattern;
            uint64_t values[] = {seed, seed ^ UINT64_C(0x222233337777aaaa), ~seed};
            for (unsigned zf = 0; zf < 2; ++zf) {
                uint64_t expected = values[entries[i].expected[zf]];
                uint64_t a = entries[i].source(zf, values[0], values[1], values[2]);
                uint64_t b = entries[i].output(zf, values[0], values[1], values[2]);
                if (a != expected || b != expected) {
                    fprintf(stderr, "entry %zu pattern %u zf %u\\n", i, pattern, zf);
                    return 1;
                }
                ++checks;
            }
        }
    }
    printf("%zu", checks);
    return 0;
}
"""


def decode_leaf(decoder, data):
    instructions = {i.address: i for i in decoder.disasm(data, 0)}
    assert 0 < len(data) <= 64 and sum(i.size for i in instructions.values()) == len(data)
    for i in instructions.values():
        if i.mnemonic in ("je", "jne", "jmp"):
            target, = i.operands
            assert target.type == capstone.x86.X86_OP_IMM and i.address < target.imm and target.imm in instructions
        else:
            assert (i.mnemonic, i.op_str) in (("mov", "rax, rcx"), ("mov", "rax, rdx"), ("ret", ""), ("nop", ""))
    return instructions


def return_register(instructions, offset, zf):
    # Index of the caller's original RAX, RCX or RDX, selected by the source function.
    result = 0
    for _ in range(len(instructions)):
        i = instructions[offset]
        offset += i.size
        if i.mnemonic == "ret":
            return result
        if i.mnemonic == "mov":
            result = 1 if i.op_str == "rax, rcx" else 2
        if i.mnemonic == "jmp" or (i.mnemonic == "je" and zf) or (i.mnemonic == "jne" and not zf):
            offset = i.operands[0].imm
    raise AssertionError("Witness did not return")


def check():
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise RuntimeError("This host check uses the Linux x86-64 calling convention")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    asm, declarations, entries, inputs = [".text"], [], [], {}
    witnesses = 0
    for report in REPORTS:
        data = (EVIDENCE / report).read_bytes()
        inputs[report] = hashlib.sha256(data).hexdigest()
        for case in json.loads(data)["comparison"]["witnesses"]:
            source = bytes.fromhex(case["input_bytes"] if "input_bytes" in case else case["source"])
            output = bytes.fromhex(case["output_bytes"])
            src, dst = decode_leaf(decoder, source), decode_leaf(decoder, output)
            for label, body in (("src", source), ("dst", output)):
                asm.extend((f".L{label}_{witnesses}:", ".byte " + ", ".join(map(hex, body))))
            for offset in (0, *case["registered"]):
                new_offset = case["source_to_output"][str(offset)]
                assert new_offset in dst
                names = []
                for tag, start in (("src", offset), ("dst", new_offset)):
                    fn = f"entry_{witnesses}_{offset}_{tag}"
                    names.append(fn)
                    declarations.append(f"extern Leaf {fn};")
                    # SysV supplies (ZF, RAX, RCX, RDX) in (RDI, RSI, RDX, RCX).
                    asm.extend((f".globl {fn}", f".type {fn}, @function", f"{fn}:", "movq %rsi, %rax",
                                "xchgq %rcx, %rdx", "cmpq $1, %rdi", f"jmp .L{tag}_{witnesses}+{start}"))
                flags = [str(return_register(src, offset, zf)) for zf in (0, 1)]
                entries.append("{" + ", ".join((*names, "{" + ", ".join(flags) + "}")) + "}")
            witnesses += 1
    asm.append('.section .note.GNU-stack,"",@progbits')
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        assembly, driver, binary = (directory / name for name in ("witness.S", "check.c", "check"))
        assembly.write_text("\n".join(asm) + "\n")
        driver.write_text(C_DRIVER.replace("DECLARATIONS", "\n".join(declarations)).replace("ENTRIES", ",\n".join(entries)))
        subprocess.run(["cc", "-std=c11", "-O2", "-o", binary, driver, assembly], check=True)
        actual = int(subprocess.check_output([binary], text=True))
    assert actual == len(entries) * 64
    return dict(inputs=inputs, host="Linux x86_64", witnesses=witnesses, entry_pairs=len(entries),
                zero_flag_values=2, register_patterns=32, return_value_comparisons=actual)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    report = json.dumps(check(), indent=2) + "\n"
    if args.out:
        args.out.write_text(report)
    else:
        print(report, end="")


if __name__ == "__main__":
    main()
