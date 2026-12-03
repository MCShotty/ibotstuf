"""Follow integer branch masks through Intel's emitter, helper publication and AVX2 execution."""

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
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import x86_const as x86

from ibot.reference.vector_immediates import immediate_broadcast, keeps_vector_immediate, register_broadcast
from ibot.reference.vector_integer_recipes import has_packed_accumulator_result
from ibot.reference.vector_masks import packed_integer_compare
from ibot.reference.vector_opcodes import lookup_packed_opcode
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_float_execution import FLAGS, PACKED, SCALAR, STRIDE, source_bytes
from .audit_intel_vectorizer_float_helper import FloatHelperProbe, MASK_RESOLVED, NESTED_RETURN, SCANNED_CALLS
from .audit_intel_vectorizer_initial_plan import COUNT_ACCEPTED, HelperPlanProbe
from .audit_intel_vectorizer_integer_builders import install_methods
from .audit_intel_vectorizer_integer_predicates import branch_bytes
from .audit_intel_vectorizer_mask_operand import value_table
from .audit_intel_vectorizer_plan_emission import DISPATCH, MASK_INPUT, RECIPE_RETURN
from .audit_intel_vectorizer_relocated_calls import emit_rows, row_symbol
from .audit_intel_x86_emission import EmissionProbe
from .check_profiled_scalar_image import require_avx_host
from .check_promoted_fallback_image import byte_directive


PREFIX, ALL_BITS = 736, 0xFFFFFFFF
IMMEDIATES = {"ADD32ri8": (1, -1), "AND32ri": (7, 0x55555555), "SHL32ri": (3, 32, 33), "SHR32ri": (3, 32, 33)}
WORDS = (0, 1, 2, 3, 7, 8, 31, 32, 0x12345678, 0x55555555, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, ALL_BITS)
LANES = (0, 1, 2, 0x55555555, 0x80000000, 0x7FFFFFFF, 0xFFFFFFFE, ALL_BITS)
COMPARE_CALL, COMPARE_RETURN, BROADCAST_CALL, BROADCAST_RETURN = 0x842DE2, 0x842DE8, 0x847E11, 0x847E14


class IntegerMaskProbe(FloatHelperProbe):
    def __init__(self, image):
        super().__init__(image)
        install_methods(self, image)
        self.trace_integer = False
        for site in (DISPATCH, RECIPE_RETURN, BROADCAST_CALL, BROADCAST_RETURN, COMPARE_CALL, COMPARE_RETURN,
                     MASK_INPUT, MASK_RESOLVED):
            self.machine.hook_add(UC_HOOK_CODE, self.observe_integer, begin=site, end=site)

    def prepare_source(self, shape, flags, condition, taken_exit):
        HelperPlanProbe.prepare_source(self, shape, flags, condition, taken_exit)
        header = self.pointer_vector(self.helper + 0x3E0)[0]
        rows = self.read_block_code(header)
        old = rows[-2]
        assert old.opcode == "CMP64rr"
        reg = (REGISTER, self.register_ids["ECX"])
        setup = (self.row("VMOVPDI2DIrr", old.location - 4, "ECX", "XMM0"),) if self.local_input else ()
        arithmetic = Row(self.form, old.location, (reg, reg, (IMMEDIATE, self.immediate)))
        self.write_block_code(header, (*rows[:-2], *setup, arithmetic, rows[-1]), 0)
        self.source_helper = self.source_graph(self.helper)

    def observe_integer(self, machine, pc, size, data):
        if not self.trace_integer:
            return
        reg = machine.reg_read
        if pc == DISPATCH:
            recipe = reg(x86.UC_X86_REG_RCX)
            self.current = None
            if self.get(recipe + 8, "B") == (36,):
                origin, = self.get(recipe + 0xA8, "Q")
                raw, = self.get(origin + 0x38, "Q")
                name = self.opcode_name(self.get(raw, "I")[0])
                if name in (self.form, "CMP32ri"):
                    self.recipes[name] = recipe
                    self.current = name
                    state = reg(x86.UC_X86_REG_RDX)
                    self.body, = self.get(state + 0x58, "Q")
                    self.before = self.read_block_code(self.body)
        elif pc == RECIPE_RETURN and self.current:
            after = self.read_block_code(self.body)
            assert after[-1] == self.before[-1] and after[:len(self.before) - 1] == self.before[:-1]
            added = after[len(self.before) - 1:-1]
            self.recipe_rows[self.current] = added
            self.current = None
        elif pc == COMPARE_CALL:
            assert self.current == "CMP32ri"
            recipe = reg(x86.UC_X86_REG_R13)
            assert recipe == self.recipes[self.current]
            origin, = self.get(recipe + 0xA8, "Q")
            selector, width = reg(x86.UC_X86_REG_RDX), reg(x86.UC_X86_REG_R8)
            assert self.get(origin + 0x170, "Q") == (selector,)
            self.compare_calls.append((selector, width))
        elif pc == COMPARE_RETURN:
            actual = self.opcode_name(reg(x86.UC_X86_REG_EAX))
            assert actual == packed_integer_compare(*self.compare_calls[-1])
        elif pc == BROADCAST_CALL:
            stack = reg(x86.UC_X86_REG_RSP)
            type_word, = self.get(reg(x86.UC_X86_REG_R9) + 8, "I")
            dest, source, width = (self.get(stack + offset, fmt)[0] for offset, fmt in ((0x20, "H"), (0x28, "H"), (0x30, "I")))
            assert (type_word & 0xFF) == 13 and self.pending_broadcast is None
            self.pending_broadcast = (reg(x86.UC_X86_REG_R8), register_broadcast(type_word >> 8, width, dest, source))
        elif pc == BROADCAST_RETURN and self.pending_broadcast:
            vector, expected = self.pending_broadcast
            start, end = self.get(vector, "2Q")
            actual = tuple(self.instruction(pos) for pos in range(start, end, 32))
            assert actual == expected
            self.entry_broadcasts.extend(actual)
            self.pending_broadcast = None
        elif pc == MASK_INPUT:
            state, key = reg(x86.UC_X86_REG_RCX), reg(x86.UC_X86_REG_RDX)
            source = "CMP32ri" if self.condition == 4 else self.form
            recipe = self.recipes[source]
            assert key == recipe + 0x70 and self.get(key + 0x28, "2Q") == (0, recipe)
            assert key not in value_table(self, state, 0x38, 120)
            entry = value_table(self, state, 0x20, 40)[key]
            slots, parts = self.get(entry + 8, "QI")
            assert parts == 1
            self.mask_value, = self.get(slots, "Q")
            raw, = self.get(self.mask_value + 0x38, "Q")
            mask_row = self.recipe_rows[source][-1]
            opcode, _, _, operands = self.instruction(raw)
            assert (opcode, operands) == (mask_row.opcode, mask_row.operands)
        elif pc == MASK_RESOLVED:
            assert self.mask_value and reg(x86.UC_X86_REG_RAX) == self.mask_value
            self.mask_reads += 1

    def check_recipe(self, name, immediate, packed):
        rows = self.recipe_rows[name]
        assert rows[-1].opcode == packed
        if keeps_vector_immediate(name):
            assert len(rows) == 1 and rows[-1].operands[-1] == (IMMEDIATE, immediate)
        else:
            assert len(rows) == 4
            dest, temporary, gpr = (rows[i].operands[0][1] for i in (2, 1, 0))
            expected = immediate_broadcast(32, 256, dest, temporary, gpr, immediate)
            assert [(r.opcode, r.operands) for r in rows[:-1]] == [(r.opcode, r.operands) for r in expected]
            broadcast_index = 1 if has_packed_accumulator_result(name) else -1
            assert rows[-1].operands[broadcast_index] == (REGISTER, dest)

    def complete(self, form, immediate, condition, local_input):
        self.form, self.immediate, self.condition, self.local_input = form, immediate, condition, local_input
        self.final_helper, self.cache_hits, self.mask_reads, self.mask_value = 0, 0, 0, 0
        self.compare_calls, self.entry_broadcasts, self.recipes, self.recipe_rows = [], [], {}, {}
        self.pending_broadcast, self.current = None, None
        gate = self.run("head_6", "branch_and_returns", condition, False)
        assert gate["outcome"] == "count_accepted" and gate["used_call_outputs"] == [1, 1, 1]
        assert not self.fixture_relinks and not self.supply_type
        self.preheader = self.pointer_vector(self.clone + 0x3E0)[0]
        self.preheader_predecessors, self.stack_ops = [], []
        hook = self.machine.hook_add(UC_HOOK_MEM_WRITE, self.body_write, begin=self.body_slot, end=self.body_slot + 7)
        self.trace_integer = self.continuing = True
        try:
            self.advance(COUNT_ACCEPTED, NESTED_RETURN)
        finally:
            self.trace_integer = self.continuing = False
            self.machine.hook_del(hook)
        assert self.mask_reads == 1 and self.pending_broadcast is None
        assert self.publications == [self.body] and self.get(self.body_slot, "Q") == (self.body,)
        assert self.compare_calls == ([(32, 256)] if condition == 4 else [])
        assert list(self.recipe_rows) == ([form, "CMP32ri"] if condition == 4 else [form])
        self.check_recipe(form, immediate, lookup_packed_opcode(form, 32, 256))
        if condition == 4:
            self.check_recipe("CMP32ri", 0, packed_integer_compare(32, 256))
        ecx = self.register_ids["ECX"]
        assert tuple(self.entry_broadcasts) == (() if local_input else register_broadcast(32, 256, ecx, ecx))
        blocks = self.pointer_vector(self.clone + 0x3E0)
        self.entry_setup = []
        for i, block in enumerate(blocks):
            rows = self.read_block_code(block)
            for j, row in enumerate(rows):
                if row.opcode == "VBROADCASTSSYrr" and row.operands == ((REGISTER, ecx), (REGISTER, ecx)):
                    assert "DIV32r" in {r.opcode for r in rows} and block != self.body
                    self.entry_setup.append(dict(block=i, instruction=j))
        assert len(self.entry_setup) == int(not local_input) and self.body == blocks[-1]
        working = self.read_block_code(self.body)
        self.advance(NESTED_RETURN, SCANNED_CALLS)
        dest, = self.pointer_vector(self.final_helper + 0x3E0)
        final = self.read_block_code(dest)
        assert self.nested_results == [1] and self.requests == 1 and self.cache_hits == 2
        assert final == (*working[:-2], Row("RET64", 0))
        symbol, name = self.registered_symbol(self.final_helper)
        callers = self.finish_caller()
        assert name == "FinalVectorFUNCat0x602" and self.calls(self.read_block_code(callers[-1])) == symbol
        assert self.calls(self.read_block_code(callers[2])) == self.calls(self.source_caller[2][1]) != symbol
        assert self.source_graph(self.helper) == self.source_helper and self.read_block_code(dest) == final
        return final


def encode_case(probe, encoder, decoder, form, immediate, condition, local_input, *, prefix_address=PREFIX):
    final = probe.complete(form, immediate, condition, local_input)
    literal, = {row_symbol(probe, row) for row in final if row.opcode == "VBROADCASTSSYrm"}
    targets = {literal: ("literal", 0)}
    scalar, flags, offset = source_bytes(probe, encoder, decoder, targets)
    packed = emit_rows(probe, encoder, decoder, final, PACKED, targets)
    decoded = list(decoder.disasm(bytes.fromhex(packed["code"]), PACKED))
    assert len(packed["references"]) == 16 and sum(i.size for i in decoded) == len(packed["code"]) // 2
    assert len(decoded) == len(final) and decoded[-1].mnemonic == "ret"
    operator, = (i for i, row in enumerate(final) if row.opcode == lookup_packed_opcode(form, 32, 256))
    cmp_rows = [i for i, row in enumerate(final) if row.opcode == "VPCMPEQDYrr"]
    assert len(cmp_rows) == 1 + (condition == 4)
    mask = cmp_rows[0] if condition == 4 else operator
    neg, = (i for i in decoded if i.mnemonic == "vxorpd")
    joined = decoded[-2]
    assert joined.mnemonic == "vorpd"
    mask_reg = decoded[mask].reg_name(decoded[mask].operands[0].reg)
    neg_reg = neg.reg_name(neg.operands[0].reg)
    join_reg = joined.reg_name(joined.operands[0].reg)
    assert neg.reg_name(neg.operands[1].reg) == joined.reg_name(joined.operands[1].reg) == mask_reg
    assert joined.reg_name(joined.operands[2].reg) == neg_reg
    input_index = 2 if has_packed_accumulator_result(form) else 1
    source_reg = decoded[operator].reg_name(decoded[operator].operands[input_index].reg)
    if not local_input:
        assert final[operator].operands[1] == (REGISTER, probe.register_ids["ECX"]) and source_reg == "ymm1"
        for ins in decoded[:operator]:
            assert not {ins.reg_name(reg) for reg in ins.regs_access()[1]} & {"xmm1", "ymm1", "zmm1"}
    prefix = emit_rows(probe, encoder, decoder, final[:mask + 1], prefix_address, targets)
    header = probe.pointer_vector(probe.helper + 0x410)[0]
    branch = branch_bytes(probe, encoder, (probe.read_block_code(header)[-1],))
    assert bytes.fromhex(scalar)[offset] == bytes.fromhex(branch)[0] == 0x70 + condition
    return dict(form=form, immediate=immediate, condition=condition, source_input="literal" if local_input else "ECX",
                packed_operand=source_reg, mask_register=mask_reg, complement_register=neg_reg, join_register=join_reg,
                compare_requests=probe.compare_calls, entry_broadcasts=probe.entry_broadcasts, clone_setup=probe.entry_setup,
                recipes={k: [r.opcode for r in rows] for k, rows in probe.recipe_rows.items()}, scalar=scalar,
                flags_prefix=flags, diagnostic_branch=branch, packed=packed["code"], packed_prefix=prefix["code"],
                machine_operation=decoded[operator].mnemonic + " " + decoded[operator].op_str,
                instructions=len(decoded), redirected_calls=3)


def assembly(cases, *, prefix_address=PREFIX, stride=STRIDE):
    lines = [".text"]
    for i, case in enumerate(cases):
        for role, offset in (("scalar", SCALAR), ("packed", PACKED), ("branch", FLAGS), ("mask", prefix_address)):
            name = f"{role}_{i}"
            lines.extend((f".globl {name}", f"{name}:", "subq $8,%rsp", "movq %rcx,(%rsp)", "vzeroall",
                          "vmovdqu (%rdx),%ymm1", "movl %esi,%ecx", f"imulq ${stride},%rdi,%rdi",
                          f"leaq .Ldata{i}+{offset}(%rip),%r11", "addq %rdi,%r11", "cmpq %r11,%r11",
                          "call *%r11", "movq (%rsp),%r10", "movl %ecx,(%r10)", "movl %eax,4(%r10)",
                          f"vmovdqu %{case['mask_register']},8(%r10)", f"vmovdqu %{case['complement_register']},40(%r10)",
                          f"vmovdqu %{case['join_register']},72(%r10)", "movl %r9d,104(%r10)",
                          "vzeroupper", "addq $8,%rsp", "ret"))
        lines.extend((".balign 32", f".Ldata{i}:"))
        for j, word in enumerate(WORDS):
            cell = f".Lcell{i}_{j}"
            lines.extend((f"{cell}:", f".long {word}", f".org {cell}+{SCALAR}", byte_directive(bytes.fromhex(case["scalar"])),
                          f".org {cell}+{PACKED}", byte_directive(bytes.fromhex(case["packed"])), f".org {cell}+{FLAGS}",
                          byte_directive(bytes.fromhex(case["flags_prefix"])), "pushfq", "popq %r9",
                          byte_directive(bytes.fromhex(case["diagnostic_branch"])), f".org {cell}+{prefix_address}",
                          byte_directive(bytes.fromhex(case["packed_prefix"])), "ret", f".org {cell}+{stride}"))
    return "\n".join((*lines, '.section .note.GNU-stack,"",@progbits', ""))


def calculate(form, value, immediate, *, packed):
    if form in ("ADD32ri8", "ADD32i32"):
        return (value + immediate) & ALL_BITS
    if form in ("AND32ri", "AND32i32"):
        return value & immediate & ALL_BITS
    if form == "OR32i32":
        return (value | immediate) & ALL_BITS
    count = immediate & (255 if packed else 31)
    if form == "SHL32ri":
        return (value << count) & ALL_BITS
    assert form == "SHR32ri"
    return value >> count


def execute(library, index, case, *, branch_oracle=None):
    functions = [getattr(library, f"{role}_{index}") for role in ("scalar", "packed", "branch", "mask")]
    for fn in functions:
        fn.argtypes = (ctypes.c_size_t, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p)
        fn.restype = None
    buffers = [ctypes.create_string_buffer(108) for _ in functions]
    counts, examples = Counter(), []
    form, immediate, equality = case["form"], case["immediate"], case["condition"] == 4
    local = case["source_input"] == "literal"
    for j, gpr, inverted in product(range(len(WORDS)), (0, ALL_BITS), (False, True)):
        lanes = tuple((v ^ ALL_BITS) if inverted else v for v in LANES)
        lane_array = (ctypes.c_uint32 * 8)(*lanes)
        for fn, output in zip(functions, buffers, strict=True):
            fn(j, gpr, lane_array, output)
        scalar, final, diagnostic, prefix = (b.raw for b in buffers)
        source_value = WORDS[j] if local else gpr
        expected = calculate(form, source_value, immediate, packed=False)
        scalar_offset = 4 if has_packed_accumulator_result(form) else 0
        assert struct.unpack_from("<I", scalar, scalar_offset)[0] == expected
        zero = True if form.startswith("SH") and immediate % 32 == 0 else expected == 0
        flags, = struct.unpack_from("<I", diagnostic, 104)
        assert bool(flags & 64) == zero
        if branch_oracle is None:
            taken = zero == equality
        else:
            expected_flags, taken = branch_oracle(form, source_value, immediate, case["condition"])
            assert flags & 0x8c5 == expected_flags  # OF, SF, ZF, PF and CF
        assert struct.unpack_from("<I", diagnostic, 4)[0] == int(taken)
        input_lanes = (WORDS[j],) * 8 if local else lanes
        results = tuple(calculate(form, value, immediate, packed=True) for value in input_lanes)
        mask = tuple((ALL_BITS if value == 0 else 0) for value in results) if equality else results
        actual = struct.unpack_from("<8I", prefix, 8)
        assert actual == mask
        assert struct.unpack_from("<8I", final, 40) == tuple(ALL_BITS ^ value for value in mask)
        assert struct.unpack_from("<8I", final, 72) == (ALL_BITS,) * 8
        if branch_oracle is not None:
            boolean_masks = tuple(ALL_BITS if branch_oracle(form, v, immediate, case["condition"])[1] else 0 for v in input_lanes)
            counts["lanes_matching_scalar_predicate"] += sum(a == b for a, b in zip(actual, boolean_masks, strict=True))
        counts.update(pairs=1, scalar_taken=int(taken), lanes=len(mask), partial_mask_lanes=sum(v not in (0, ALL_BITS) for v in mask),
                      mixed_masks=int(len(set(mask)) > 1))
        if WORDS[j] in (2, 0x80000000) and gpr == 0 and not inverted:
            examples.append(dict(literal=WORDS[j], ecx=gpr, ymm1=lanes, scalar_result=expected, scalar_taken=taken, packed_mask=actual))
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
    cases = [encode_case(probe, encoder, decoder, form, imm, cc, local)
             for form, values in IMMEDIATES.items() for imm, cc, local in product(values, (4, 5), (False, True))]
    with TemporaryDirectory() as directory:
        path = Path(directory)
        (path / "masks.S").write_text(assembly(cases))
        subprocess.run(["cc", "-shared", "-fPIC", "-nostdlib", "masks.S", "-o", "masks.so"], cwd=path, check=True)
        library = ctypes.CDLL(str(path / "masks.so"))
        totals = Counter()
        for i, case in enumerate(cases):
            totals.update(execute(library, i, case))
    return dict(sha256=REFERENCE_SHA256, published_helpers=len(cases), redirected_calls=sum(c["redirected_calls"] for c in cases),
                stages=["original automatic loop and helper selection", "packed recipe result cached and read by the opposite arm",
                        "register assignment, helper publication and redirection of three caller sites",
                        "complete x86-64 scalar and packed helper execution plus independently relocated prefixes"],
                literal_inputs=WORDS, ecx_inputs=(0, ALL_BITS), ymm1_inputs=(LANES, [ALL_BITS ^ v for v in LANES]),
                hardware=totals, cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
