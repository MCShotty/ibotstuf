"""Execute the original caller's three helper calls, their spills and the following arithmetic."""

import argparse
from collections import Counter
import ctypes
import hashlib
from itertools import product
import json
import math
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.vector_registers import vector_memory_opcode
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_float_execution import (
    ALL_BITS, PACKED, SCALAR, ArithmeticArms, doubled_bits, encode_case, input_words,
)
from .audit_intel_vectorizer_float_helper import SAVE_METHOD
from .audit_intel_vectorizer_relocated_calls import emit_rows
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_shortening import BUILDER, RETURN
from .check_profiled_scalar_image import require_avx_host
from .check_promoted_fallback_image import byte_directive


ENTRIES = {"scalar_calls": 544, "scalar_math": 608, "packed_calls": 720, "packed_math": 1008}
STRIDE = 2048
DATA = ((3, -2, 0.5, -0.25, 4, 8, -1, 0), (-0.0, 1.5, -2.5, 0.75, 6, 1, -0.5, 5),
        (-7, 0.25, -1.5, 1, 0, -0.0, 10, -4))
SEED2 = tuple(0x10203040 + i for i in range(8))
SEED3 = tuple(0xF0E0D0C0 - i for i in range(8))


def spill_selections(p):
    # Stop at the instruction that hands the selected opcode to the operand builder.
    vm = p.machine
    context = vm.context_save()
    handoff = 0x3A650A
    hook = vm.hook_add(UC_HOOK_CODE, lambda machine, *_: machine.emu_stop(), begin=handoff, end=handoff)
    output, memory = p.reserve(24), p.reserve(48)
    p.put(memory, "6Q", p.register_ids["RSP"], 1, 0, 0, 0, 0)
    results = []
    try:
        vm.ctl_flush_tb()
        for width, flag in product((0, 32, 64, 128, 255, 256, 257, 512, (1 << 32) + 64, (1 << 32) + 256),
                                   (0, 1, 2, 255, 256)):
            stack = p.stack_pointer
            p.put(stack, "Q", RETURN)
            p.put(stack + 0x28, "3Q", width, p.mc_context, flag)
            for reg, value in ((x86.UC_X86_REG_RSP, stack), (x86.UC_X86_REG_RCX, BUILDER),
                               (x86.UC_X86_REG_RDX, output), (x86.UC_X86_REG_R8, p.register_ids["YMM2"]),
                               (x86.UC_X86_REG_R9, memory)):
                vm.reg_write(reg, value)
            vm.emu_start(SAVE_METHOD, RETURN, count=100)
            pc = vm.reg_read(x86.UC_X86_REG_RIP)
            assert pc in (handoff, RETURN)
            opcode = p.opcode_name(vm.reg_read(x86.UC_X86_REG_EDX)) if pc == handoff else None
            assert opcode == vector_memory_opcode(width, flag)
            results.append(dict(width=width, flag=flag, opcode=opcode))
    finally:
        vm.hook_del(hook)
        vm.context_restore(context)
    return results


def check_spills(p, rows):
    rsp = (REGISTER, p.register_ids["RSP"])
    memory = (rsp, (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, 0), (REGISTER, 0))
    assert len(rows) == 27
    for i in range(3):
        enter_a, save_a, enter_b, save_b, call, load_b, leave_b, load_a, leave_a = rows[9 * i:9 * i + 9]
        assert call.opcode == "CALL64pcrel32" and call.location == 0x130 + i
        for enter, leave in ((enter_a, leave_a), (enter_b, leave_b)):
            assert (enter.opcode, leave.opcode) == ("SUB64ri32", "ADD64ri32")
            assert enter.operands == leave.operands == (rsp, rsp, (IMMEDIATE, 32))
        for name, save, load in (("YMM2", save_a, load_a), ("YMM3", save_b, load_b)):
            register = (REGISTER, p.register_ids[name])
            assert save.opcode == vector_memory_opcode(256, 0) and save.operands == (*memory, register)
            assert load.opcode == vector_memory_opcode(256, 1) and load.operands == (register, *memory)


def caller_case(p, encoder, decoder, header, condition, double_taken):
    helper = encode_case(p, encoder, decoder, header, condition, double_taken)
    blocks = p.pointer_vector(p.function + 0x3E0)
    sections = {}
    for version, block, multiply in (("scalar", blocks[2], "VMULSSrm_Int"), ("packed", blocks[-1], "VMULPSYrm")):
        rows = p.read_block_code(block)
        pivot, = [i for i, r in enumerate(rows) if r.opcode == multiply]
        calls, arithmetic = rows[:pivot - 1], rows[pivot - 1:pivot + 2]
        if version == "scalar":
            assert [r.opcode for r in calls] == ["CMP64rr"] + ["CALL64pcrel32"] * 3
            assert [r.opcode for r in arithmetic] == ["VMOVSSrm", multiply, "VMOVAPSrr"]
            target = SCALAR
        else:
            check_spills(p, calls)
            assert [r.opcode for r in arithmetic] == ["VMOVDQUYrm", multiply, "VMOVAPSYrr"]
            target = PACKED
        targets = {p.calls(calls): (version + "_helper", target)}
        for name, instructions in (("calls", calls), ("math", (*calls, *arithmetic))):
            key = f"{version}_{name}"
            encoded = emit_rows(p, encoder, decoder, instructions, ENTRIES[key], targets)
            assert len(encoded["references"]) == 3
            sections[key] = encoded["code"]
    return dict(header_loads=header, condition=condition, double_on_taken=double_taken,
                consumed_outputs=helper["consumed_call_outputs"], scalar_helper=helper["scalar"],
                packed_helper=helper["packed"], caller=sections)


def assembly(cases, words):
    lines = [".text"]
    for i, case in enumerate(cases):
        for name, offset in ENTRIES.items():
            public = f"{name}_{i}"
            lines.extend((f".globl {public}", f"{public}:", "pushq %rbx", "subq $16,%rsp", "stmxcsr (%rsp)",
                          "movl $0x1f80,4(%rsp)", "ldmxcsr 4(%rsp)", "vzeroall", "movq %rdx,%rbx",
                          "vmovdqu 36(%rbx),%ymm2", "vmovdqu 68(%rbx),%ymm3", "movl $1,%eax",
                          f"leaq .Lgroup{i}+{offset}(%rip),%r8", f"imulq ${STRIDE},%rdi,%rdi", "addq %rdi,%r8",
                          "movq %rsp,%r10", "call *%r8", "subq %rsp,%r10", "movq %r10,128(%rsi)",
                          "vmovdqu %ymm0,(%rsi)", "vmovdqu %ymm1,32(%rsi)", "vmovdqu %ymm2,64(%rsi)",
                          "vmovdqu %ymm3,96(%rsi)", "ldmxcsr (%rsp)", "vzeroupper", "addq $16,%rsp", "popq %rbx", "ret"))
        lines.extend((".balign 32", f".Lgroup{i}:"))
        for j, word in enumerate(words):
            label = f".Ltest{i}_{j}"
            lines.extend((f"{label}:", f".long {word}", f".org {label}+{SCALAR}",
                          byte_directive(bytes.fromhex(case["scalar_helper"])), f".org {label}+{PACKED}",
                          byte_directive(bytes.fromhex(case["packed_helper"]))))
            for name, offset in ENTRIES.items():
                # The ret after the observation point belongs to the measurement wrapper.
                lines.extend((f".org {label}+{offset}", byte_directive(bytes.fromhex(case["caller"][name])), "ret"))
            lines.append(f".org {label}+{STRIDE}")
    return "\n".join((*lines, '.section .note.GNU-stack,"",@progbits', ""))


def execute(fn, index, data):
    output = ctypes.create_string_buffer(136)
    fn(index, output, data)
    assert struct.unpack_from("<Q", output.raw, 128) == (0,)
    return tuple(struct.unpack_from("<8I", output.raw, 32 * n) for n in range(4))


def float_words(values):
    return struct.unpack("<8I", struct.pack("<8f", *values))


def host(cases, words):
    require_avx_host()
    assert "avx2" in Path("/proc/cpuinfo").read_text().split()
    data_sets = []
    for values in DATA:
        inputs, squares = float_words(values), float_words([v * v for v in values])
        # RBX points to the guard word. Both original callers address element 1 through RAX.
        storage = ctypes.create_string_buffer(struct.pack("<25I", 0x7FAABBCC, *inputs, *SEED2, *SEED3))
        data_sets.append((inputs, squares, storage))
    zero_tail = (0,) * 7
    totals = Counter()
    with TemporaryDirectory() as directory:
        work = Path(directory)
        (work / "calls.S").write_text(assembly(cases, words))
        subprocess.run(["cc", "-shared", "-fPIC", "-o", "calls.so", "calls.S"], cwd=work, check=True)
        library = ctypes.CDLL(str(work / "calls.so"))
        for i, case in enumerate(cases):
            functions = {name: getattr(library, f"{name}_{i}") for name in ENTRIES}
            for fn in functions.values():
                fn.argtypes, fn.restype = [ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p], None
            counts = Counter()
            for j, word in enumerate(words):
                doubled = doubled_bits(word)
                a, b = (struct.unpack("<f", v.to_bytes(4, "little"))[0] for v in (word, doubled))
                zero_flag = math.isnan(a) or a == b
                taken = zero_flag if case["condition"] == 4 else not zero_flag
                scalar_word = doubled if taken == case["double_on_taken"] else word
                packed_word = word if case["double_on_taken"] else doubled
                for inputs, squares, storage in data_sets:
                    source, packed = [execute(functions[k], j, storage) for k in ("scalar_calls", "packed_calls")]
                    assert source == ((scalar_word, *zero_tail), (doubled, *zero_tail), SEED2, SEED3)
                    assert packed == ((packed_word,) * 8, (ALL_BITS,) * 8, SEED2, SEED3)
                    source_math, packed_math = [execute(functions[k], j, storage) for k in ("scalar_math", "packed_math")]
                    assert source_math == ((inputs[0], *zero_tail), (squares[0], *zero_tail), (squares[0], *zero_tail), SEED3)
                    assert packed_math == (inputs, squares, squares, SEED3)
                    counts.update(caller_pairs=1, stack_checks=4, differing_xmm0_after_calls=int(scalar_word != packed_word),
                                  differing_xmm1_after_calls=int(doubled != ALL_BITS), same_low_words_after_multiply=1)
            case["hardware"] = dict(counts)
            totals.update(counts)
    return dict(totals)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    probe, encoder = ArithmeticArms(image), EmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    cases = [caller_case(probe, encoder, decoder, h, c, t) for h, c, t in product((2, 6, 10), (4, 5), (False, True))]
    words = input_words()
    return dict(sha256=REFERENCE_SHA256, literal_words=[f"{v:08x}" for v in words], input_vectors=DATA,
                spill_selections=spill_selections(probe), totals=host(cases, words), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
