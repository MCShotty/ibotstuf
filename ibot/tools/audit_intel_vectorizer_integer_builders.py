"""Replay Intel's packed integer comparison selector and its x86 broadcast builders."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn import x86_const as x86

from ibot.reference.vector_immediates import immediate_broadcast, keeps_vector_immediate, register_broadcast
from ibot.reference.vector_masks import packed_integer_compare
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_integer_predicates import IntegerPlans
from .audit_intel_x86_shortening import BUILDER, MASK64, OPCODE_COUNT, VTABLE, map_ranges


REG_BROADCAST, IMM_BROADCAST, KEEP_IMMEDIATE, PACKED_COMPARE = 0x3A60E0, 0x3A6180, 0x3A6D80, 0x3A72B0
METHODS = {0x240: IMM_BROADCAST, 0x248: REG_BROADCAST, 0x2A8: KEEP_IMMEDIATE, 0x328: PACKED_COMPARE}
RANGES = {
    "single_register_broadcast": (REG_BROADCAST, 0x3A6177),
    "move_immediate_and_broadcast_low_bits": (IMM_BROADCAST, 0x3A62EE),
    "check_machine_opcode_name": (KEEP_IMMEDIATE, 0x3A6DFD),
    "select_packed_integer_compare": (PACKED_COMPARE, 0x3A72C8),
    "choose_integer_compare_from_the_source_recipe": (0x842D86, 0x842DF7),
    "build_then_cache_the_packed_comparison": (0x842E76, 0x842EB4),
    "test_whether_to_retain_an_immediate": (0x847BF0, 0x847C11),
    "call_immediate_broadcast": (0x847D0E, 0x847D41),
    "call_register_broadcast": (0x847DCD, 0x847E14),
}


def install_methods(probe, image):
    map_ranges(probe.machine, image, RANGES.values(), UC_PROT_EXEC | UC_PROT_READ, reuse_pages=True)
    for offset, address in METHODS.items():
        assert image.get_qword_at_rva(VTABLE + offset) == image.OPTIONAL_HEADER.ImageBase + address
        probe.put(VTABLE + offset, "Q", address)


def selector_controls(probe):
    output = []
    for selector, bits in product((0, *range(30, 43), 32 + (1 << 32), MASK64),
                                 (0, 64, 128, 255, 256, 257, 512, 256 + (1 << 32), MASK64)):
        opcode = probe.call(PACKED_COMPARE, ((x86.UC_X86_REG_RDX, selector), (x86.UC_X86_REG_R8, bits)))
        actual = probe.opcode_name(opcode) if opcode else None
        assert actual == packed_integer_compare(selector, bits)
        output.append(dict(selector=selector, vector_bits=bits, opcode=actual))
    return output


def broadcast_controls(probe):
    compiler, = probe.get(probe.module + 0x1D0, "Q")
    state, = probe.get(compiler, "Q")
    output, storage, operands = probe.reserve(24), probe.reserve(4 * 32), probe.reserve(16)
    probe.put_instruction(storage, operands, probe.opcodes["RET64"], 0, 17, ())
    types = ((8, "CL"), (16, "CX"), (32, "ECX"), (64, "RCX"))
    widths = (64, 128, 255, 256, 257, 512, 256 + (1 << 32))
    vectors, counts = [], Counter()
    for (size, register), bits, high in product(types, widths, (0, 1 << 16)):
        typ = state + probe.expected_type(probe.register_ids[register])
        dest, temporary, integer = (probe.register_ids[s] | high for s in ("YMM5", "XMM3", "EAX"))
        for immediate in (None, 0, 1, 0x80000000, 0x100000003, MASK64 - 3):
            probe.put(output, "3Q", storage, storage + 32, storage + 4 * 32)
            if immediate is None:
                address, args = REG_BROADCAST, (dest, temporary, bits)
                expected = register_broadcast(size, bits, dest, temporary)
            else:
                address, args = IMM_BROADCAST, (dest, temporary, integer, immediate, bits)
                expected = immediate_broadcast(size, bits, dest, temporary, integer, immediate)
            probe.put(probe.stack_pointer + 0x28, f"{len(args)}Q", *args)
            probe.call(address, ((x86.UC_X86_REG_RCX, BUILDER), (x86.UC_X86_REG_R8, output),
                                 (x86.UC_X86_REG_R9, typ)), count=5000)
            first, end, limit = probe.get(output, "3Q")
            assert (first, end, limit) == (storage, storage + 32 * (1 + len(expected)), storage + 128)
            assert probe.instruction(first) == ("RET64", 0, 17, ())
            emitted = tuple(probe.instruction(pos) for pos in range(first + 32, end, 32))
            assert emitted == expected
            role = "register" if immediate is None else "immediate"
            counts[role] += 1
            counts[role + "_emitted"] += int(bool(emitted))
            if emitted:
                vectors.append(dict(builder=role, element_bits=size, vector_bits=bits, register_high_bits=high,
                                    immediate=immediate, rows=emitted))
    return dict(element_widths=[s for s, _ in types], vector_widths=widths, counts=counts, nonempty=vectors)


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    image = pefile.PE(data=data, fast_load=True)
    ins, spans = observe_instruction_ranges(dll, image, RANGES)
    for address, mnemonic, operand in (
        (0x3A72B2, "cmp", "r8, 0x100"), (0x3A72BB, "cmp", "rdx, 0x20"),
        (0x3A72BF, "mov", "ecx, 0x33eb"), (0x842DE2, "call", "qword ptr [rax + 0x328]"),
        (0x842EAF, "call", "0x276cf0"), (0x847C03, "call", "qword ptr [rax + 0x2a8]"),
        (0x847D3D, "call", "qword ptr [rsp + 0x50]"), (0x847DED, "mov", "r10, qword ptr [r8 + 0x248]"),
        (0x3A6104, "cmp", "dword ptr [rsp + 0x90], 0x100"), (0x3A61B3, "cmp", "dword ptr [rbp + 0x7f], 0x100"),
    ):
        assert (ins[address].mnemonic, ins[address].op_str) == (mnemonic, operand)
    probe = IntegerPlans(image)
    install_methods(probe, image)
    probe.form = "ADD32ri8"
    gate = probe.run("head_6", "branch_and_returns", 4, False)
    assert gate["outcome"] == "count_accepted" and not probe.supply_type and not probe.fixture_relinks
    instruction = probe.stack_pointer - 0x500
    kept = []
    for opcode in range(OPCODE_COUNT):
        probe.put(instruction, "I", opcode)
        actual = bool(probe.call(KEEP_IMMEDIATE, ((x86.UC_X86_REG_RCX, BUILDER), (x86.UC_X86_REG_RDX, instruction))) & 255)
        name = probe.opcode_name(opcode)
        assert keeps_vector_immediate(name) == actual, name
        if actual:
            kept.append(name)
    return dict(sha256=REFERENCE_SHA256, ranges=spans, opcodes_checked=OPCODE_COUNT, immediate_names=kept,
                selectors=selector_controls(probe), broadcasts=broadcast_controls(probe))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
