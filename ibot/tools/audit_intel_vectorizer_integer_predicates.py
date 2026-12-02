"""Recover how Intel's vector planner reuses flag definitions or inserts a compare with zero."""

import argparse
from collections import Counter
import ctypes
import hashlib
from itertools import product
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.vector_masks import integer_compare_immediate, prepare_branch_comparison
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_branch_predicates import READ_CONDITION, STORE
from .audit_intel_vectorizer_counter_storage import initialize_terminal_trap
from .audit_intel_vectorizer_helper_registration import SCAFFOLD_RETURN
from .audit_intel_vectorizer_initial_plan import COUNT_ACCEPTED, HelperPlanProbe
from .audit_intel_x86_emission import EXPRESSION, EmissionProbe
from .audit_intel_x86_shortening import BUILDER, MASK64, OPCODE_COUNT, VTABLE
from .check_promoted_fallback_image import byte_directive


COMPARE_IMMEDIATE, PLAN_DONE = 0x3A4040, 0x34882E
INT_CMP, FLOAT_CMP = 0x3A3120, 0x39D3D0
RANGES = {
    "reuse_compare_or_check_equality_and_integer_type": (0x3486AC, 0x348735),
    "insert_lifted_compare_and_connect_branch_flags": (0x348735, 0x3487B3),
    "store_existing_selector": (STORE, PLAN_DONE),
    "build_register_immediate_compare": (COMPARE_IMMEDIATE, 0x3A4174),
    "classify_integer_compare": (0x309CB0, 0x309CDC),
    "classify_scalar_float_compare": (FLOAT_CMP, 0x39D3FD),
    "match_comiss": (0x3092D0, 0x3092E3),
    "match_vucomiss": (0x307FB0, 0x307FD2),
}
FORMS = {"ADD32ri8": 32, "ADD64ri8": 64, "AND32ri": 32, "SUB64ri8": 64,
         "CMP32rr": 32, "CMP64rr": 64, "TEST32rr": 32, "TEST64rr": 64}


class IntegerPlans(HelperPlanProbe):
    def __init__(self, image):
        super().__init__(image)
        initialize_terminal_trap(self, image)

    def prepare_source(self, shape, flags, condition, taken_exit):
        super().prepare_source(shape, flags, condition, taken_exit)
        header = self.pointer_vector(self.helper + 0x3E0)[0]
        rows = list(self.read_block_code(header))
        assert rows[-2].opcode == "CMP64rr" and rows[-1].opcode == "JCC_1"
        registers = ("ECX", "EDX") if FORMS[self.form] == 32 else ("RCX", "RDX")
        dst, src = ((REGISTER, self.register_ids[r]) for r in registers)
        operands = (dst, src) if self.form.endswith("rr") else (dst, dst, (IMMEDIATE, 1))
        rows[-2] = Row(self.form, rows[-2].location, operands)
        self.write_block_code(header, rows, 0)
        self.source_helper = self.source_graph(self.helper)

    def inspect(self, form, condition):
        self.form = form
        gate = self.run("head_6", "branch_and_returns", condition, False)
        assert gate["outcome"] == "count_accepted" and not self.supply_type and not self.fixture_relinks
        consumes_result = not form.startswith(("CMP", "TEST"))
        assert gate["used_call_outputs"] == [int(consumes_result)] * 3
        header = self.pointer_vector(self.clone + 0x3E0)[1]
        lifted = self.read_tree(self.get(self.module, "Q")[0])[self.clone]
        block = self.read_tree(self.get(lifted, "Q")[0])[header]
        before = self.read_block_code(header)
        nodes = self.read_vector(block + 0x10)
        producer, branch = nodes[-2:]
        operands = self.operand_slots(branch)
        flags = operands[-1]
        assert self.get(flags, "Q") == (producer,) and flags in self.uses(producer)
        assert before[-2].opcode == form and before[-1].operands[-1] == (IMMEDIATE, condition)
        assert self.get(producer + 0x170, "Q") == (MASK64,)
        result_type, = self.get(producer + 8, "Q")
        kind, = self.get(result_type + 8, "B")
        action, selector = prepare_branch_comparison(self.opcodes[form], condition, kind)
        frames, builders = [], []

        def trace(machine, pc, size, data):
            reg = machine.reg_read
            stack = reg(x86.UC_X86_REG_RSP)
            if pc == READ_CONDITION and reg(x86.UC_X86_REG_RDI) == producer:
                assert reg(x86.UC_X86_REG_EAX) == condition
                frames.append(stack)
            elif frames == [stack]:
                if pc == 0x348735:
                    start, end = self.get(stack + 0x40, "2Q")
                    assert end == start + 32
                    builders.append(self.instruction(start))
                if pc == PLAN_DONE:
                    machine.emu_stop()

        sites = (READ_CONDITION, 0x348735, PLAN_DONE)
        hooks = [self.machine.hook_add(UC_HOOK_CODE, trace, begin=s, end=s) for s in sites]
        self.continuing = True
        try:
            self.machine.ctl_flush_tb()
            self.machine.emu_start(COUNT_ACCEPTED, SCAFFOLD_RETURN, count=8_000_000)
            assert len(frames) == 1 and self.machine.reg_read(x86.UC_X86_REG_RIP) == PLAN_DONE
        finally:
            self.continuing = False
            for hook in hooks:
                self.machine.hook_del(hook)
        after = self.read_block_code(header)
        final_nodes = self.read_vector(block + 0x10)
        flag_source, = self.get(flags, "Q")
        assert self.operand_slots(branch) == operands and flags in self.uses(flag_source)
        if action == "insert_zero_compare":
            canonical, physical = self.get(producer + 0x110, "2I")
            assert canonical == self.register_ids["RCX"] and physical == before[-2].operands[0][1]
            expected = integer_compare_immediate(FORMS[form], canonical, 0)
            assert builders == [expected]
            assert after == (*before[:-1], Row(expected.opcode, 0, expected.operands), before[-1])
            assert final_nodes == (*nodes[:-1], flag_source, branch)
            assert flag_source != producer and flags not in self.uses(producer)
            args = self.operand_slots(flag_source)
            assert self.get(args[0], "Q") == (producer,) and args[0] in self.uses(producer)
            constant, = self.get(args[1], "Q")
            assert len(args) == 2 and self.get(constant, "B") == (0x11,)
            assert self.get(constant + 0x18, "qI") == (0, 64)
            assert self.get(flag_source + 0x170, "Q") == (selector,)
            assert self.get(producer + 0x170, "Q") == (MASK64,)
        else:
            assert not builders and after == before and final_nodes == nodes and flag_source == producer
            assert self.get(producer + 0x170, "Q") == (MASK64 if selector is None else selector,)
        assert self.source_graph(self.helper) == self.source_helper and not self.publications
        summary = dict(producer=form, condition=condition, bits=FORMS[form], type_kind=kind, action=action,
                       selector=selector, inserted=builders, consumed_call_results=gate["used_call_outputs"],
                       branch_flag_source=after[-2].opcode)
        return summary, before[-2:], after[-3:] if builders else after[-2:]


def branch_bytes(p, encoder, rows):
    output = bytearray()
    for row in rows[:-1]:
        encoder.set_instruction(p.opcodes[row.opcode], row.operands)
        data, fixup = encoder.encode()
        assert fixup is None
        output.extend(data)
    branch = rows[-1]
    encoder.set_instruction(p.opcodes[branch.opcode], ((SYMBOL, EXPRESSION), branch.operands[-1]))
    raw, fix = encoder.encode()
    assert fix is not None and raw == bytes((0x70 + branch.operands[-1][1], 0))
    # Each original branch jumps over the three-byte fallthrough return.
    return (output + encoder.apply_fixup(3) + bytes.fromhex("31c0c3 b801000000c3")).hex()


def expected_taken(case, left, right):
    mask = (1 << case["bits"]) - 1
    left, right = left & mask, right & mask
    opcode = case["producer"]
    if opcode.startswith(("CMP", "SUB")):
        subtrahend = right if opcode.startswith("CMP") else 1
        value, carry = left - subtrahend, left < subtrahend
    elif opcode.startswith("ADD"):
        value, carry = left + 1, left == mask
    else:
        assert opcode.startswith(("TEST", "AND"))
        value, carry = left & (right if opcode.startswith("TEST") else 1), False
    flags = {2: carry, 4: (value & mask) == 0, 5: (value & mask) != 0, 10: (value & 255).bit_count() % 2 == 0}
    return int(flags[case["condition"]])


def run_branches(cases):
    values = (0, 1, 2, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x100000000, (1 << 63) - 1, 1 << 63, MASK64)
    lines = [".text"]
    for i, case in enumerate(cases):
        for role in ("source", "prepared"):
            name = f"{role}_{i}"
            lines.extend((f".globl {name}", f"{name}:", "movq %rdi,%rcx", "movq %rsi,%rdx",
                          byte_directive(bytes.fromhex(case[role]))))
    lines.append('.section .note.GNU-stack,"",@progbits')
    with TemporaryDirectory() as directory:
        path = Path(directory)
        (path / "branches.S").write_text("\n".join(lines) + "\n")
        subprocess.run(["cc", "-shared", "-fPIC", "-nostdlib", "-o", "branches.so", "branches.S"], cwd=path, check=True)
        lib = ctypes.CDLL(str(path / "branches.so"))
        for i, case in enumerate(cases):
            source, prepared = (getattr(lib, f"{role}_{i}") for role in ("source", "prepared"))
            for fn in (source, prepared):
                fn.argtypes, fn.restype = (ctypes.c_uint64, ctypes.c_uint64), ctypes.c_uint32
            taken = 0
            for left, right in product(values, repeat=2):
                result = expected_taken(case, left, right)
                assert source(left, right) == prepared(left, right) == result
                taken += result
            case["host_pairs"], case["taken"] = len(values) ** 2, taken


def compare_classes(probe):
    raw = probe.stack_pointer - 0x300
    families = {"integer": [], "floating_point": []}
    for opcode in range(OPCODE_COUNT):
        probe.put(raw, "I", opcode)
        args = ((x86.UC_X86_REG_RDX, raw),)
        integer = bool(probe.call(INT_CMP, args) & 255)
        floating = bool(probe.call(FLOAT_CMP, args) & 255)
        assert not (integer and floating)
        assert (integer or floating) == (prepare_branch_comparison(opcode, 5, 2).action == "reuse")
        if integer or floating:
            families["integer" if integer else "floating_point"].append((opcode, probe.opcode_name(opcode)))
    return families


def builder_controls(probe):
    compiler, = probe.get(probe.module + 0x1D0, "Q")
    state, = probe.get(compiler, "Q")
    output, storage = probe.reserve(24), probe.reserve(32)
    imm = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x100000000, 0xFFFFFFFF7FFFFFFF, 0xFFFFFFFF80000000, MASK64)
    results = []
    for (bits, reg), value, high in product(((8, "CL"), (16, "CX"), (32, "ECX"), (64, "RCX")), imm, (0, 1 << 16)):
        probe.put(output, "3Q", storage, storage, storage + 32)
        register = high | probe.register_ids["RCX"]
        typ = state + probe.expected_type(probe.register_ids[reg])
        probe.put(probe.stack_pointer + 0x28, "Q", value)
        probe.call(COMPARE_IMMEDIATE, ((x86.UC_X86_REG_RCX, BUILDER), (x86.UC_X86_REG_RDX, output),
                                      (x86.UC_X86_REG_R8, typ), (x86.UC_X86_REG_R9, register)), count=5000)
        first, end, last = probe.get(output, "3Q")
        assert first == storage and last == storage + 32 and end in (first, last)
        actual = probe.instruction(first) if end != first else None
        assert actual == integer_compare_immediate(bits, register, value), (bits, register, value, actual)
        results.append(dict(bits=bits, register=register, immediate=value, instruction=actual))
    return results


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(str(dll), fast_load=True)
    ins, spans = observe_instruction_ranges(dll, image, RANGES)
    for pc, mnemonic, operands in ((0x3486ED, "cmp", "ebx, 0x20"), (0x3486FA, "cmp", "byte ptr [r8 + 8], 0xd"),
                                  (0x34872F, "call", "qword ptr [rax + 0x1b8]"), (0x348774, "call", "0x830bc0"),
                                  (0x348781, "mov", "qword ptr [rax + 0x170], 0x20"), (0x3487AE, "call", "0x827830")):
        assert (ins[pc].mnemonic, ins[pc].op_str) == (mnemonic, operands)
    assert image.get_qword_at_rva(VTABLE + 0x1B8) == image.OPTIONAL_HEADER.ImageBase + COMPARE_IMMEDIATE
    p, encoder = IntegerPlans(image), EmissionProbe(image)
    families = compare_classes(p)
    cases = []
    for form, cc in product(FORMS, (2, 4, 5, 10)):
        summary, before, after = p.inspect(form, cc)
        cases.append(dict(summary, source=branch_bytes(p, encoder, before), prepared=branch_bytes(p, encoder, after)))
    controls = builder_controls(p)
    run_branches(cases)
    return dict(sha256=REFERENCE_SHA256, ranges=spans, opcode_count=OPCODE_COUNT, reused_forms=families,
                builder_controls=controls, planner_actions=Counter(c["action"] for c in cases),
                host_pairs=sum(c["host_pairs"] for c in cases),
                fixtures=["decoded scalar helpers admitted by the original caller and nested count checks",
                          "original planner visit, instruction insertion and lifted flags use through the end of that visit",
                          "actual scalar pre- and post-preparation instruction sequences on the Linux x86-64 host"],
                cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
