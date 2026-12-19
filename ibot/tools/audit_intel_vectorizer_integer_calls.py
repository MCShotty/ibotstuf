"""Measure integer inputs, masks and saved registers at consecutive iBOT helper calls."""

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

from .audit_intel_icp_index_vector import REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_float_calls import SEED2, SEED3, check_spills
from .audit_intel_vectorizer_float_execution import PACKED, SCALAR
from .audit_intel_vectorizer_integer_masks import ALL_BITS, LANES, WORDS, IntegerMaskProbe, calculate, encode_case
from .audit_intel_vectorizer_relocated_calls import emit_rows
from .audit_intel_x86_emission import EmissionProbe
from .check_profiled_scalar_image import require_avx_host
from .check_promoted_fallback_image import byte_directive


ENTRIES = {"scalar_1": 640, "scalar_2": 768, "scalar_3": 896,
           "packed_1": 1024, "packed_2": 1280, "packed_3": 1536, "packed_plain": 1792}
STRIDE = 2048
SEED_RSI = 0x1289ABCD76543210
POST, STACK, OUTPUT_SIZE = 160, 312, 320


def caller_sections(probe, encoder, decoder, form, immediate, condition, local):
    leaf = encode_case(probe, encoder, decoder, form, immediate, condition, local)
    assert (leaf["mask_register"], leaf["complement_register"], leaf["join_register"]) == ("ymm2", "ymm3", "ymm2")
    # The measurement wrapper keeps its output address in R12 across the original instructions.
    for field, address in (("scalar", SCALAR), ("packed", PACKED)):
        for ins in decoder.disasm(bytes.fromhex(leaf[field]), address):
            assert not {ins.reg_name(r) for r in ins.regs_access()[1]} & {"r12", "r12d", "r12w", "r12b"}
    blocks = probe.pointer_vector(probe.function + 0x3E0)
    scalar = probe.read_block_code(blocks[2])[:4]
    assert [r.opcode for r in scalar] == ["CMP64rr"] + ["CALL64pcrel32"] * 3
    assert scalar[0].operands == tuple((REGISTER, probe.register_ids[r]) for r in ("RCX", "RDX"))
    packed = probe.read_block_code(blocks[-1])[:33]
    groups = [packed[i:i + 11] for i in range(0, 33, 11)]
    for push, *_, pop in groups:
        assert (push.opcode, pop.opcode) == ("PUSH64r", "POP64r")
        assert push.operands == pop.operands == ((REGISTER, probe.register_ids["RSI"]),)
    check_spills(probe, [r for group in groups for r in group[1:-1]])
    targets = {probe.calls(scalar): ("scalar", SCALAR), probe.calls(packed): ("packed", PACKED)}
    assert len(targets) == 2
    sections = {}
    for name, address in ENTRIES.items():
        role, count = name.split("_")
        plain = count == "plain"
        n = 3 if plain else int(count)
        rows = scalar[:1 + n] if role == "scalar" else packed[:11 * n]
        emitted = emit_rows(probe, encoder, decoder, rows, address, targets)
        refs = emitted["references"]
        assert len(refs) == n and all(r["target"] == role and r["kind"] == 136 for r in refs)
        code = bytes.fromhex(emitted["code"])
        after_call = refs[-1]["offset"] + 5
        assert 0 < after_call <= len(code) and (after_call == len(code)) == (role == "scalar")
        sections[name] = dict(code=emitted["code"], after_call=after_call, call_offsets=[r["offset"] for r in refs])
    return dict(form=form, immediate=immediate, condition=condition, source_input=leaf["source_input"],
                scalar=leaf["scalar"], packed=leaf["packed"], caller=sections)


def snapshot(offset):
    lines = [f"movl %ecx,{offset}(%r12)", f"movq %rsi,{offset + 8}(%r12)", f"movq %rsp,{offset + 16}(%r12)"]
    lines.extend(f"vmovdqu %ymm{i},{offset + 24 + 32 * i}(%r12)" for i in range(4))
    return lines


def assembly(cases):
    lines = [".text"]
    for i, case in enumerate(cases):
        for name, address in ENTRIES.items():
            symbol = f"{name}_{i}"
            lines.extend((f".globl {symbol}", f"{symbol}:", "pushq %r12", "movq %rcx,%r12", f"movq %rsp,{STACK}(%r12)",
                          "vzeroall", "vmovdqu (%rdx),%ymm1", "vmovdqu 32(%rdx),%ymm2", "vmovdqu 64(%rdx),%ymm3",
                          "movl %esi,%ecx", f"movabsq ${SEED_RSI},%rsi", f"imulq ${STRIDE},%rdi,%rdi",
                          f"leaq .Ldata{i}+{address}(%rip),%r11", "addq %rdi,%r11", "call *%r11",
                          *snapshot(POST), "vzeroupper", "popq %r12", "ret"))
        lines.extend((".balign 32", f".Ldata{i}:"))
        for j, word in enumerate(WORDS):
            cell = f".Lcell{i}_{j}"
            lines.extend((f"{cell}:", f".long {word}", f".org {cell}+{SCALAR}", byte_directive(bytes.fromhex(case["scalar"])),
                          f".org {cell}+{PACKED}", byte_directive(bytes.fromhex(case["packed"]))))
            for name, address in ENTRIES.items():
                section = case["caller"][name]
                code = bytes.fromhex(section["code"])
                lines.append(f".org {cell}+{address}")
                if name == "packed_plain":
                    lines.append(byte_directive(code))
                else:
                    # All earlier calls run uninterrupted. These stores only observe the final return, before reloads.
                    split = section["after_call"]
                    lines.extend((byte_directive(code[:split]), *snapshot(0)))
                    if code[split:]:
                        lines.append(byte_directive(code[split:]))
                lines.append("ret")
            lines.append(f".org {cell}+{STRIDE}")
    return "\n".join((*lines, '.section .note.GNU-stack,"",@progbits', ""))


def state(data, offset):
    ecx, rsi, rsp = struct.unpack_from("<I4xQQ", data, offset)
    vectors = tuple(struct.unpack_from("<8I", data, offset + 24 + 32 * i) for i in range(4))
    return (ecx, rsi, *vectors), rsp


def execute(library, index, case):
    functions = {name: getattr(library, f"{name}_{index}") for name in ENTRIES}
    for fn in functions.values():
        fn.argtypes = (ctypes.c_size_t, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p)
        fn.restype = None
    counts, examples = Counter(), []
    form, immediate = case["form"], case["immediate"]
    local, equality = case["source_input"] == "literal", case["condition"] == 4
    ones = (ALL_BITS,) * 8
    for j, gpr, inverted in product(range(len(WORDS)), (0, ALL_BITS), (False, True)):
        word = WORDS[j]
        lanes = tuple(v ^ ALL_BITS for v in LANES) if inverted else LANES
        registers = (ctypes.c_uint32 * 24)(*lanes, *SEED2, *SEED3)
        measured = {}
        for name, fn in functions.items():
            output = ctypes.create_string_buffer(OUTPUT_SIZE)
            fn(j, gpr, registers, output)
            before, depth = state(output.raw, 0)
            after, end = state(output.raw, POST)
            start, = struct.unpack_from("<Q", output.raw, STACK)
            assert start == end
            if name != "packed_plain":
                assert start - depth == (8 if name.startswith("scalar_") else 80)
            measured[name] = before, after

        scalar_input, packed_input = gpr, lanes
        call_states = []
        for n in (1, 2, 3):
            scalar, scalar_restored = measured[f"scalar_{n}"]
            packed, restored = measured[f"packed_{n}"]
            scalar_input = calculate(form, word if local else scalar_input, immediate, packed=False)
            assert scalar == scalar_restored == (scalar_input, SEED_RSI, (word,) + (0,) * 7, lanes, SEED2, SEED3)
            values = tuple(calculate(form, v, immediate, packed=True) for v in ((word,) * 8 if local else packed_input))
            mask = tuple((ALL_BITS if v == 0 else 0) for v in values) if equality else values
            complement = tuple(ALL_BITS ^ v for v in mask)
            assert packed == (gpr, 0 if equality else immediate, (word,) * 8, ones, ones, complement)
            assert restored == (gpr, SEED_RSI, (word,) * 8, ones, SEED2, SEED3)
            packed_input = restored[3]
            counts.update(caller_pairs=1, vector_restore_checks=2, rsi_restore_checks=1, observed_mask_lanes=8)
            call_states.append(dict(scalar_ecx=scalar[0], packed_ecx=packed[0],
                                    mask_from_measured_complement=[ALL_BITS ^ v for v in packed[5]]))
        assert measured["packed_plain"][1] == measured["packed_3"][1]
        counts.update(uninterrupted_three_call_checks=1, balanced_stack_checks=len(functions))
        if word == 2 and gpr == 0 and not inverted:
            examples.append(dict(literal=word, ecx=gpr, incoming_ymm1=lanes, calls=call_states))
    case["hardware"], case["examples"] = counts, examples
    return counts


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    require_avx_host()
    assert "avx2" in Path("/proc/cpuinfo").read_text().split()
    image = pefile.PE(data=data, fast_load=True)
    probe, encoder = IntegerMaskProbe(image), EmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    cases = [caller_sections(probe, encoder, decoder, form, imm, cc, local)
             for (form, imm), cc, local in product((("ADD32ri8", 1), ("AND32ri", 7)), (4, 5), (False, True))]
    with TemporaryDirectory() as directory:
        path = Path(directory)
        (path / "calls.S").write_text(assembly(cases))
        subprocess.run(["cc", "-shared", "-nostdlib", "-fPIC", "calls.S", "-o", "calls.so"], cwd=path, check=True)
        library, totals = ctypes.CDLL(str(path / "calls.so")), Counter()
        for i, case in enumerate(cases):
            totals.update(execute(library, i, case))
    return dict(sha256=REFERENCE_SHA256, callers=len(cases), saved_registers=["RSI", "YMM2", "YMM3"],
                caller_save_bytes=72, incoming_rsi=SEED_RSI, incoming_ymm2=SEED2, incoming_ymm3=SEED3,
                literals=WORDS, hardware=totals, cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
