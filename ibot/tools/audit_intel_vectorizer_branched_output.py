"""Execute the complete scalar and transformed callers of Intel's two-return floating-point helper."""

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
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_caller_layout import set_row
from .audit_intel_vectorizer_float_execution import ArithmeticArms, PACKED, SCALAR, source_bytes
from .audit_intel_vectorizer_live_result import LiveResult, input_word
from .audit_intel_vectorizer_relocated_calls import emit_rows, row_symbol
from .audit_intel_vectorizer_translation_metadata import place_caller
from .audit_intel_vectorizer_writer_layout import check_layout, measure_blocks
from .audit_intel_x86_emission import EmissionProbe
from .check_profiled_scalar_image import require_avx_host
from .check_promoted_fallback_image import byte_directive


SOURCE, RETURNED = 1024, 2048
COUNTS = (1, 2, 7, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32, 33, 63, 64, 65)
LITERALS = (-0.5, 1.0, 1.5, 2.0)
INPUTS = (1.0, 2.0, 3.0, 4.0, -1.0, 0.5, 1.5, -2.0, 0.25, 1.25)
ORACLE = """
#include <math.h>
#include <stdint.h>
uint8_t reference_byte(float input, float xmm0) {
    float multiple = xmm0 * input;
    float sum = fmaf(multiple, input, multiple);
    float product = fmaf(sum - xmm0, sum, multiple);
    float quotient = (product * sum + product) / multiple;
    return (uint8_t)(int32_t)quotient;
}
"""


def complete_caller(p, encoder, writer, decoder, address, has_vector):
    layout = check_layout(writer, decoder, measure_blocks(p, encoder), False, 1, True)
    blocks = p.pointer_vector(p.function + 0x410)
    targets = {p.calls(p.read_block_code(blocks[2])): ("scalar_helper", SCALAR)}
    if has_vector:
        targets[p.registered_symbol(p.final_helper)[0]] = ("packed_helper", PACKED)
    parts, placeholders = [], []
    for i, (block, offset) in enumerate(zip(blocks, layout["offsets"], strict=True)):
        rows = []
        for index, row in enumerate(p.read_block_code(block)):
            if row.opcode in ("JCC_1", "JMP_1"):
                continue
            if row.opcode == "PHI":
                assert p.opcodes[row.opcode] == 0
                set_row(encoder, p.opcodes, row)
                assert encoder.encode() == (b"", None)
                placeholders.append((i, index, len(row.operands)))
            else:
                rows.append(row)
        part = emit_rows(p, encoder, decoder, rows, address + offset, targets)
        parts.append(dict(part, address=offset))
    regions = place_caller(parts, layout)
    instructions = list(decoder.disasm(regions, address))
    assert sum(ins.size for ins in instructions) == len(regions)
    calls = [ins.operands[0].imm for ins in instructions if ins.mnemonic == "call"]
    assert calls == [SCALAR] * 3 + ([PACKED] * 3 if has_vector else [])
    starts = {ins.address for ins in instructions}
    assert all(ins.operands[0].imm in starts for ins in instructions if ins.group(capstone.CS_GRP_JUMP))
    output_stores = [ins for ins in instructions if ins.mnemonic == "mov" and ins.op_str == "byte ptr [rdi + rax], r11b"]
    assert len(output_stores) == 1
    store_offset = output_stores[0].address - address
    assert layout["offsets"][2] <= store_offset < layout["offsets"][3]
    if has_vector:
        assert placeholders == [(len(blocks) - 1, 30, 8), (len(blocks) - 1, 37, 0)]
        assert not any(ins.operands and ins.operands[0].type == capstone.x86.X86_OP_MEM
                       and ins.operands[0].mem.base == capstone.x86.X86_REG_RDI for ins in instructions
                       if ins.address >= address + layout["offsets"][-1])
    else:
        assert not placeholders
    return dict(code=regions.hex(), offsets=layout["offsets"], calls=calls, byte_store=store_offset,
                zero_byte_rows=placeholders)


def build(before, after, encoder, writer, decoder, mode, header, condition, doubled_arm):
    before.seed_arithmetic_defaults()
    before.double_taken = doubled_arm
    before.prepare_source(f"head_{header}", "branch_and_returns", condition, False)
    literal = row_symbol(before, before.source_helper[0][1][0])
    scalar_leaf, _, _ = source_bytes(before, encoder, decoder, {literal: ("float", 0)})
    source = complete_caller(before, encoder, writer, decoder, SOURCE, False)
    final, consumed = after.complete(header, condition, doubled_arm)
    literal = row_symbol(after, after.source_helper[0][1][0])
    packed_leaf = emit_rows(after, encoder, decoder, final, PACKED, {literal: ("float", 0)})["code"]
    copied_scalar, _, _ = source_bytes(after, encoder, decoder, {literal: ("float", 0)})
    assert copied_scalar == scalar_leaf
    returned = complete_caller(after, encoder, writer, decoder, RETURNED, True)
    assert (len(source["offsets"]), len(returned["offsets"])) == (4, 10)
    return dict(mode=mode, header=header, condition=condition, double_on_taken=doubled_arm,
                consumed_outputs=consumed, source=source, returned=returned, scalar_helper=scalar_leaf,
                packed_helper=packed_leaf)


def assembly(cases):
    lines = [".text"]
    for i, case in enumerate(cases):
        for j, literal in enumerate(LITERALS):
            label = f".Lcase{i}_{j}"
            for name in ("source", "returned"):
                fn = f"{name}_{i}_{j}"
                lines.extend((f".globl {fn}", f"{fn}:", "pushq %rbx", "subq $48,%rsp", "stmxcsr 32(%rsp)",
                              "movl $0x1f80,36(%rsp)", "ldmxcsr 36(%rsp)", "vzeroall", "movq %rdx,%r8",
                              "movq %rsi,%rdx", "movq %rdi,%rcx", f"call {label}_{name}", "ldmxcsr 32(%rsp)",
                              "vzeroupper", "addq $48,%rsp", "popq %rbx", "ret"))
            lines.extend((".balign 32", f"{label}:", f".long {input_word(literal)}"))
            for offset, name, code in ((SCALAR, "scalar_helper", case["scalar_helper"]),
                                       (PACKED, "packed_helper", case["packed_helper"]),
                                       (SOURCE, "source", case["source"]["code"]),
                                       (RETURNED, "returned", case["returned"]["code"])):
                lines.extend((f".org {label}+{offset},0xcc", f"{label}_{name}:", byte_directive(bytes.fromhex(code))))
    return "\n".join((*lines, '.section .note.GNU-stack,"",@progbits', ""))


def host(cases):
    require_avx_host()
    assert {"avx2", "fma"} <= set(Path("/proc/cpuinfo").read_text().split())
    values = tuple(INPUTS[n % len(INPUTS)] for n in range(max(COUNTS)))
    with TemporaryDirectory() as directory:
        work = Path(directory)
        (work / "loops.S").write_text(assembly(cases))
        (work / "oracle.c").write_text(ORACLE)
        subprocess.run(["cc", "-O2", "-shared", "-fPIC", "-mfma", "-ffp-contract=off", "-o", "loops.so",
                        "loops.S", "oracle.c", "-lm"], cwd=work, check=True)
        lib = ctypes.CDLL(str(work / "loops.so"))
        lib.reference_byte.argtypes, lib.reference_byte.restype = [ctypes.c_float] * 2, ctypes.c_uint8
        totals = Counter()
        for i, case in enumerate(cases):
            counts, examples = Counter(), []
            for j, literal in enumerate(LITERALS):
                taken = (literal == 2 * literal) if case["condition"] == 4 else (literal != 2 * literal)
                returned_word = 2 * literal if taken == case["double_on_taken"] else literal
                expected = bytes(lib.reference_byte(v, returned_word if case["mode"] == "live" else v) for v in values)
                functions = [getattr(lib, f"{name}_{i}_{j}") for name in ("source", "returned")]
                for fn in functions:
                    fn.argtypes, fn.restype = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p], ctypes.c_uint64
                for alignment, fill in product((0, 1), (0xA5, 0x5A)):
                    source = ctypes.create_string_buffer(4 * len(values) + 96)
                    output = ctypes.create_string_buffer(len(values) + 96)
                    start = 32 + (-ctypes.addressof(source)) % 32 + alignment
                    dest = 32 + (-ctypes.addressof(output)) % 32 + alignment
                    initial = bytearray([0xC7]) * len(source)
                    struct.pack_into(f"<{len(values)}f", initial, start, *values)
                    ctypes.memmove(source, bytes(initial), len(initial))
                    for n in COUNTS:
                        rounded = n // 8 * 8 if n > 8 else 0
                        observed = []
                        for fn, skip in zip(functions, (0, rounded), strict=True):
                            ctypes.memset(output, fill, len(output))
                            answer = fn(ctypes.addressof(source) + start, n, ctypes.addressof(output) + dest)
                            want = bytearray([fill]) * len(output)
                            want[dest + skip:dest + n] = expected[skip:n]
                            assert answer == n and output.raw == want and source.raw == initial
                            observed.append(output.raw[dest:dest + n])
                        counts.update(caller_pairs=1, same_output=int(observed[0] == observed[1]),
                                      different_output=int(observed[0] != observed[1]), retained_bytes=rounded,
                                      scalar_remainder_bytes=n - rounded)
                        if literal == 1 and alignment == 0 and fill == 0xA5 and n in (8, 9, 16, 17):
                            examples.append(dict(count=n, initial_byte=fill, source=observed[0].hex(), returned=observed[1].hex()))
            case["hardware"], case["examples"] = dict(counts), examples
            totals.update(counts)
    return dict(totals)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    encoder, writer = EmissionProbe(image), BranchFixupProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    cases = []
    for mode, probe_type in (("overwritten", ArithmeticArms), ("live", LiveResult)):
        before, after = probe_type(image), probe_type(image)
        for header, cond, arm in product((2, 10), (4, 5), (False, True)):
            cases.append(build(before, after, encoder, writer, decoder, mode, header, cond, arm))
    return dict(sha256=REFERENCE_SHA256, input_pattern=INPUTS, helper_literals=LITERALS, counts=COUNTS,
                alignments_mod_32=[0, 1], initial_output_bytes=[0xA5, 0x5A], totals=host(cases), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
