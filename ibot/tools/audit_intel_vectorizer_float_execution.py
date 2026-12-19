"""Execute Intel's scalar and automatically generated branched helpers with observable arm arithmetic."""

import argparse
from collections import Counter
import ctypes
import hashlib
from itertools import product
import json
import math
from pathlib import Path
from random import Random
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import x86_const as x86

from ibot.reference.vector_masks import compare_immediate, lifted_branch_predicate
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_caller_layout import place_blocks, set_row
from .audit_intel_vectorizer_float_helper import COUNT_ACCEPTED, FloatHelperProbe, NESTED_RETURN, SCANNED_CALLS
from .audit_intel_vectorizer_relocated_calls import emit_rows, row_symbol
from .audit_intel_x86_emission import EmissionProbe
from .check_profiled_scalar_image import require_avx_host
from .check_promoted_fallback_image import byte_directive


SCALAR, PACKED, FLAGS, STRIDE = 32, 256, 640, 1024
ALL_BITS, INFINITY, QUIET_BIT = 0xFFFFFFFF, 0x7F800000, 0x400000
UCOMISS_RELATIONS = {(0, 0, 0): "greater", (1, 0, 0): "equal", (0, 0, 1): "less", (1, 1, 1): "unordered"}


class ArithmeticArms(FloatHelperProbe):
    expected_outputs = ("ZMM1",)

    def record_return_count(self, machine, pc, size, data):
        super().record_return_count(machine, pc, size, data)
        stack = machine.reg_read(x86.UC_X86_REG_RSP)
        head, count = self.get(stack + 0x40, "2Q")
        pending = [self.get(head + 8, "Q")[0]]
        keys = []
        while pending:
            node = pending.pop()
            if node != head:
                left, _, right = self.get(node, "3Q")
                keys.append(self.get(node + 0x1C, "I")[0])
                pending.extend((left, right))
        assert len(keys) == len(set(keys)) == count
        self.consumed_registers.append(sorted(keys))

    def prepare_source(self, shape, flags, condition, taken_exit):
        super().prepare_source(shape, flags, condition, taken_exit)
        header, target, fallthrough = self.pointer_vector(self.helper + 0x3E0)
        assert self.pointer_vector(header + 0x28) == (target, fallthrough)
        for block, register in ((header, "XMM1"), (target if self.double_taken else fallthrough, "XMM0")):
            rows = self.read_block_code(block)
            assert rows[-2].opcode in ("VUCOMISSrr", "CMP64rr")
            add = self.row("VADDSSrr_Int", rows[-2].location - 4, register, register, register)
            self.write_block_code(block, (*rows[:-2], add, *rows[-2:]), 0)
        self.source_helper = self.source_graph(self.helper)

    def complete(self, header, condition, double_taken):
        self.double_taken, self.final_helper, self.cache_hits = double_taken, 0, 0
        self.consumed_registers = []
        result = self.run(f"head_{header}", "branch_and_returns", condition, False)
        assert result["outcome"] == "count_accepted" and not self.fixture_relinks and not self.supply_type
        expected = sorted(self.register_ids[name] for name in self.expected_outputs)
        assert result["used_call_outputs"] == [len(expected)] * 3
        assert self.consumed_registers == [expected] * 3
        names = {number: name for name, number in self.register_ids.items()}
        consumed = [[names[key] for key in keys] for keys in self.consumed_registers]
        self.preheader = self.pointer_vector(self.clone + 0x3E0)[0]
        self.preheader_predecessors, self.stack_ops = [], []
        self.continuing = True
        try:
            self.advance(COUNT_ACCEPTED, NESTED_RETURN)
        finally:
            self.continuing = False
        body, = self.get(self.body_slot, "Q")
        assert body == self.pointer_vector(self.clone + 0x3E0)[-1]
        working = self.read_block_code(body)
        self.advance(NESTED_RETURN, SCANNED_CALLS)
        block, = self.pointer_vector(self.final_helper + 0x3E0)
        final = self.read_block_code(block)
        assert self.nested_results == [1] and self.requests == 1 and self.cache_hits == 2
        assert len(final) == 39 and working[:-2] == final[:-1] and final[-1].opcode == "RET64"
        callers = self.finish_caller()
        assert self.calls(self.read_block_code(callers[-1])) == self.registered_symbol(self.final_helper)[0]
        assert self.calls(self.read_block_code(callers[2])) == self.calls(self.source_caller[2][1])
        assert self.source_graph(self.helper) == self.source_helper and self.read_block_code(block) == final
        return final, consumed


def source_bytes(p, encoder, decoder, targets):
    blocks = p.pointer_vector(p.helper + 0x410)
    labels = {p.get(b + 0x70, "Q")[0]: i for i, b in enumerate(blocks)}
    rows = tuple(p.read_block_code(b) for b in blocks)
    starts, encoded = place_blocks(p, encoder, rows, labels, 1)
    scalar, exits = bytearray(), []
    for i, entries in enumerate(encoded):
        assert len(scalar) == starts[i] - starts[0]
        has_branch = entries[-1][0].opcode in ("JCC_1", "JCC_4")
        body = entries[:-1] if has_branch else entries
        part = emit_rows(p, encoder, decoder, [r for r, _, _ in body], SCALAR + len(scalar), targets)
        scalar.extend(bytes.fromhex(part["code"]))
        if has_branch:
            branch, raw, fixup = entries[-1]
            target = labels[row_symbol(p, branch)]
            set_row(encoder, p.opcodes, branch)
            assert encoder.encode() == (raw, fixup)
            code = encoder.apply_fixup(starts[target] - starts[0] - len(scalar) - len(raw))
            ins, = decoder.disasm(code, SCALAR + len(scalar))
            assert ins.operands[0].imm == SCALAR + starts[target] - starts[0] and target == 2 and i == 0
            exits.append(ins.address - SCALAR)
            scalar.extend(code)
    assert len(exits) == 1
    # Read the unmodified flags directly after the same scalar comparison in a separate copy.
    prefix = emit_rows(p, encoder, decoder, rows[0][:-1], FLAGS, targets)
    return scalar.hex(), prefix["code"], exits[0]


def encode_case(p, encoder, decoder, header, condition, double_taken):
    final, consumed = p.complete(header, condition, double_taken)
    symbols = {row_symbol(p, r) for _, rows, _ in p.source_helper for r in rows if r.opcode == "VMOVSSrm"}
    literal, = symbols
    assert {row_symbol(p, r) for r in final if r.opcode == "VBROADCASTSSYrm"} == symbols
    targets = {literal: ("float", 0)}
    scalar, prefix, branch_offset = source_bytes(p, encoder, decoder, targets)
    packed = emit_rows(p, encoder, decoder, final, PACKED, targets)
    assert len(packed["references"]) == 16 and all(ref["target"] == "float" for ref in packed["references"])
    instructions = list(decoder.disasm(bytes.fromhex(packed["code"]), PACKED))
    assert len(instructions) == 39 and sum(i.size for i in instructions) == len(packed["code"]) // 2
    ops = [i.mnemonic for i in instructions]
    assert ops.count("vaddps") == 2 and ops[-2:] == ["vorpd", "ret"]
    comparison, = [i for i, row in zip(instructions, final, strict=True) if row.opcode == "VCMPPSYrri"]
    neg, = (i for i in instructions if i.mnemonic == "vxorpd")
    joined = instructions[-2]
    neg_reg, join_reg = neg.reg_name(neg.operands[0].reg), joined.reg_name(joined.operands[0].reg)
    assert bytes.fromhex(scalar)[branch_offset] == 0x70 + condition
    assert neg_reg == "ymm3" and join_reg == "ymm1"
    assert comparison.bytes[-1] == compare_immediate(lifted_branch_predicate(condition))
    return dict(header_loads=header, scalar_condition=condition, double_on_taken=double_taken,
                scalar=scalar, scalar_branch_offset=branch_offset, flags_prefix=prefix, packed=packed["code"],
                immediate=comparison.bytes[-1], complement=neg_reg, join=join_reg,
                consumed_call_outputs=consumed)


def input_words():
    magnitudes = (0, 1, 0x7FFFFF, 0x800000, 0x3E800000, 0x3F800000, 0x3FC00000,
                  0x7EFFFFFF, 0x7F000000, 0x7F7FFFFF, INFINITY, 0x7FC12345, 0x7F812345)
    words = [value | sign for value in magnitudes for sign in (0, 1 << 31)]
    rng = Random(528)
    words.extend(rng.getrandbits(32) for _ in range(64))
    assert len(set(words)) == len(words)
    return words


def doubled_bits(bits):
    """binary32 x+x with round-to-nearest-even, preserving a NaN's sign and payload."""
    magnitude, sign = bits & 0x7FFFFFFF, bits & 0x80000000
    if magnitude > INFINITY:
        return bits | QUIET_BIT
    if magnitude >= 0x7F000000:
        return sign | INFINITY
    if magnitude < 0x800000:
        return sign | (2 * magnitude)
    return bits + 0x800000


def assembly(cases, words):
    lines = [".text"]
    for i, case in enumerate(cases):
        for kind, entry in (("source", SCALAR), ("packed", PACKED), ("flags", FLAGS)):
            func = f"{kind}_{i}"
            lines.extend((f".globl {func}", f"{func}:", "subq $24,%rsp", "stmxcsr (%rsp)",
                          "movl $0x1f80,4(%rsp)", "ldmxcsr 4(%rsp)", "vzeroall",
                          f"leaq .Ldata{i}+{entry}(%rip),%r8", f"imulq ${STRIDE},%rdi,%rdi",
                          "addq %rdi,%r8", "call *%r8", "movq %rax,104(%rsi)", "vmovdqu %ymm0,(%rsi)",
                          f"vmovdqu %{case['join']},32(%rsi)", f"vmovdqu %{case['complement']},64(%rsi)",
                          "stmxcsr 96(%rsi)", "ldmxcsr (%rsp)", "vzeroupper", "addq $24,%rsp", "ret"))
        lines.extend((".balign 32", f".Ldata{i}:"))
        for j, word in enumerate(words):
            label = f".Lcell{i}_{j}"
            lines.extend((f"{label}:", f".long {word}", f".org {label}+{SCALAR}",
                          byte_directive(bytes.fromhex(case["scalar"])), f".org {label}+{PACKED}",
                          byte_directive(bytes.fromhex(case["packed"])), f".org {label}+{FLAGS}",
                          byte_directive(bytes.fromhex(case["flags_prefix"])), "pushfq", "popq %rax", "ret",
                          f".org {label}+{STRIDE}"))
    return "\n".join((*lines, '.section .note.GNU-stack,"",@progbits', ""))


def read_result(fn, index):
    result = ctypes.create_string_buffer(112)
    fn(index, result)
    return (struct.unpack_from("<8I", result.raw), struct.unpack_from("<8I", result.raw, 32),
            struct.unpack_from("<8I", result.raw, 64), struct.unpack_from("<I", result.raw, 96)[0],
            struct.unpack_from("<Q", result.raw, 104)[0])


def host(cases, words, *, record_conditions=False):
    require_avx_host()
    assert "avx2" in Path("/proc/cpuinfo").read_text().split()
    with TemporaryDirectory() as directory:
        work = Path(directory)
        (work / "arms.S").write_text(assembly(cases, words))
        subprocess.run(["cc", "-shared", "-fPIC", "-o", "arms.so", "arms.S"], cwd=work, check=True)
        library = ctypes.CDLL(str(work / "arms.so"))
        totals = Counter()
        for i, case in enumerate(cases):
            functions = [getattr(library, f"{kind}_{i}") for kind in ("source", "packed", "flags")]
            for fn in functions:
                fn.argtypes, fn.restype = [ctypes.c_size_t, ctypes.c_void_p], None
            counts, examples, outcomes = Counter(), [], {}
            for j, word in enumerate(words):
                doubled = doubled_bits(word)
                a, b = (struct.unpack("<f", n.to_bytes(4, "little"))[0] for n in (word, doubled))
                unordered = math.isnan(a)
                scalar, packed, flags = [read_result(fn, j) for fn in functions]
                zf, pf, cf = (bool(flags[4] & (1 << bit)) for bit in (6, 2, 0))
                assert (zf, pf, cf) == (unordered or a == b, unordered, unordered or a < b)
                assert flags[4] & ((1 << 7) | (1 << 11)) == 0
                condition = case["scalar_condition"]
                # VUCOMISS clears SF and OF. Each odd-numbered Jcc inverts the preceding one.
                even_conditions = (False, cf, zf, cf or zf, False, pf, False, zf)
                taken = even_conditions[condition // 2] != bool(condition & 1)
                scalar_word = doubled if taken == case["double_on_taken"] else word
                assert scalar[0] == (scalar_word, 0, 0, 0, 0, 0, 0, 0)
                assert scalar[1] == (doubled, 0, 0, 0, 0, 0, 0, 0)
                expected_mask = (a == b) if case["immediate"] == 0 else (a != b)
                assert packed[2] == ((0 if expected_mask else ALL_BITS),) * 8 and packed[1] == (ALL_BITS,) * 8
                if condition in (4, 5):
                    assert (taken != expected_mask) == unordered
                if record_conditions:
                    relation = UCOMISS_RELATIONS[zf, pf, cf]
                    decision = dict(scalar_taken=taken, packed_true=packed[2][0] == 0)
                    assert outcomes.setdefault(relation, decision) == decision
                    counts.update(ordered_mask_differences=int(not unordered and taken != expected_mask))
                # In source-block traversal order the taken arm is emitted first.
                final_word = word if case["double_on_taken"] else doubled
                assert packed[0] == (final_word,) * 8
                signaling = unordered and not (word & QUIET_BIT)
                assert all(bool(result[3] & 1) == signaling for result in (scalar, packed, flags))
                if word in (0x3F800000, 0x80000000, 0x7FC12345, 0x7F812345):
                    examples.append(dict(input_bits=f"{word:08x}", scalar_taken=taken, packed_mask=packed[2][0] == 0,
                                         scalar_low_word=f"{scalar[0][0]:08x}", packed_low_word=f"{packed[0][0]:08x}"))
                counts.update(paired_calls=1, scalar_taken=int(taken), scalar_fallthrough=int(not taken),
                              same_low_word=int(scalar_word == final_word), different_low_word=int(scalar_word != final_word),
                              unordered_mask_differences=int(unordered and taken != expected_mask))
            case["hardware"], case["examples"] = dict(counts), examples
            if record_conditions:
                assert set(outcomes) == {"less", "equal", "greater", "unordered"}
                case["condition_outcomes"] = outcomes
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
    cases = [encode_case(probe, encoder, decoder, h, c, t) for h, c, t in product((2, 6, 10), (4, 5), (False, True))]
    words = input_words()
    return dict(sha256=REFERENCE_SHA256, input_words=[f"{v:08x}" for v in words],
                hardware=host(cases, words), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
