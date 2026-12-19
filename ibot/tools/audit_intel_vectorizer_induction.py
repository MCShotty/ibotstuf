"""Replay Intel's recognition of loop-header register recurrences."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_loop_addresses import VectorizerLoopAddressProbe
from .audit_intel_x86_shortening import BUILDER, MASK64, OPCODE_COUNT, RETURN, VTABLE, map_ranges


INDUCTION, ADD_TEST, INCREMENT_TEST = 0x3413E0, 0x3A3110, 0x3A30C0
RANGES = {
    "recognize_loop_header_recurrence": (INDUCTION, 0x341740),
    "classify_add_opcode": (0x308E60, 0x308E8F),
    "classify_zeroing_xor": (0x3A2FB0, 0x3A309D),
    "classify_recurrence_instruction": (0x3A30A0, 0x3A3117),
}
METHODS = {0x750: 0x3A2FB0, 0x758: 0x3A30A0, 0x760: INCREMENT_TEST, 0x768: ADD_TEST}
ADD_TABLE = (0x308E90, 0x308F30)
REGISTER_WIDTHS = {16: ("AX", "CX"), 32: ("EAX", "ECX"), 64: ("RAX", "RCX")}
STEPS = {"add_negative": -4, "add_zero": 0, "add_positive": 32, "subtract": 1, "overwritten": 1}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x341425, "cmp", "qword ptr [rax], rcx"), (0x34147E, "call", "0x82fc60"),
        (0x341483, "cmp", "qword ptr [rsp + 0x28], 2"), (0x34159B, "call", "qword ptr [rax + 0x758]"),
        (0x3415B7, "call", "qword ptr [rax + 0x760]"), (0x3415CF, "call", "qword ptr [rax + 0x768]"),
        (0x341630, "cmp", "rcx, r14"), (0x341637, "cmp", "byte ptr [rcx], 0x11"),
        (0x3416BC, "mov", "qword ptr [rax], rbp"), (0x3A3112, "jmp", "0x308e60"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(address)
    base = image.OPTIONAL_HEADER.ImageBase
    for slot, target in METHODS.items():
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8)) == (base + target,)
    return dict(ranges=ranges, fixtures=["decoded initialization and loop update instructions",
                                         "native register propagation, use relinking, and loop analysis",
                                         "preinitialized compiler constant and type caches",
                                         "individual induction classifier before the remaining loop checks"])


class VectorizerInductionProbe(VectorizerLoopAddressProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), ADD_TABLE), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for slot, target in METHODS.items():
            self.put(VTABLE + slot, "Q", target)

    def classify_all_opcodes(self):
        self.heap_cursor, self.allocations = self.heap_base, {}
        instruction = self.reserve(32)
        counts = Counter()
        for opcode in range(OPCODE_COUNT):
            self.put(instruction, "I", opcode)
            regs = ((UC_X86_REG_RCX, BUILDER), (UC_X86_REG_RDX, instruction))
            is_add = self.call(ADD_TEST, regs, count=128) & 0xFF
            assert is_add == (0x203 <= opcode <= 0x29E)
            is_inc = self.call(INCREMENT_TEST, regs, count=128) & 0xFF
            assert is_inc == self.opcode_name(opcode).startswith("INC")
            counts.update(opcodes=1, add_opcodes=is_add, inc_prefix_opcodes=is_inc)
        return dict(counts)

    def recurrence(self, width, initial, update, size):
        target, source = REGISTER_WIDTHS[width]
        target_operand = (REGISTER, self.register_ids[target])
        step = STEPS.get(update, 0)
        edges = ((1,), *((i + 1,) for i in range(1, size)), (1, size + 1), ())
        incoming = tuple(tuple(i for i, targets in enumerate(edges) for dst in targets if dst == k)
                         for k in range(len(edges)))
        function, blocks, module, context, compiler_state = self.prepare_decoded_blocks(
            edges, incoming, ((),) * len(edges)
        )
        self.seed_constants(module, context, compiler_state, (step,))
        if initial == "move_zero":
            opcode = {16: "MOV16ri", 32: "MOV32ri", 64: "MOV64ri32"}[width]
            first = Row(opcode, 0x110, (target_operand, (IMMEDIATE, 0)))
        elif initial == "move_register":
            first = self.row(f"MOV{width}rr", 0x110, target, source)
        else:
            first = self.row(f"XOR{width}rr", 0x110, target, target, target if initial == "zero_xor" else source)
        before = ()
        if update == "increment":
            last = self.row(f"INC{width}r", 0x140, target, target)
        elif update == "add_register":
            last = self.row(f"ADD{width}rr", 0x140, target, target, source)
        elif update == "add_memory":
            addr = ((REGISTER, self.register_ids["RBX"]), (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, 0), (REGISTER, 0))
            last = Row(f"ADD{width}rm", 0x140, (target_operand, target_operand, *addr))
        else:
            mnemonic = "SUB" if update == "subtract" else "ADD"
            last = Row(f"{mnemonic}{width}ri8", 0x140, (target_operand, target_operand, (IMMEDIATE, step & MASK64)))
            if update == "overwritten":
                before = (self.row(f"MOV{width}rr", 0x130, target, source),)
        self.write_block_code(blocks[0], (first,), 0)
        self.write_block_code(blocks[size], (*before, last), 0)
        lifted = self.run_native_lift(function, module, context, end=RETURN)
        loop = self.discover_loop(function, blocks, edges, 1, size)
        register = self.roots[self.register_ids[target]]
        phi, = (node for node in self.read_vector(lifted + 0xD0) if self.get(node + 0x110, "I") == (register,))
        mapped = self.read_tree(self.get(lifted, "Q")[0])
        first_value, = self.read_vector(mapped[blocks[0]] + 0x10)
        last_value = self.read_vector(mapped[blocks[size]] + 0x10)[-1]
        assert tuple(self.get(slot, "Q")[0] for slot in self.operand_slots(phi)) == (first_value, last_value)
        assert self.get(phi + 0x28, "Q") == (mapped[blocks[1]],)
        report = self.reserve(8)
        self.put(report, "Q", 42)
        self.put(self.stack_pointer + 0x28, "Q", report)
        before_call = self.allocations.copy()
        admitted = self.call(INDUCTION, ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, loop),
                                        (UC_X86_REG_R8, phi), (UC_X86_REG_R9, module)), count=200_000) & 0xFF
        assert self.allocations == before_call
        expected = initial == "zero_xor" and update in (
            "increment", "add_negative", "add_zero", "add_positive", "add_memory"
        )
        assert admitted == expected, (width, initial, update, size)
        assert self.get(report, "Q") == (last_value if expected else 42,)
        result = dict(cases=1, admitted=admitted, memory_updates=int(bool(admitted and update == "add_memory")))
        return result, dict(admitted=bool(admitted), initial=first.opcode, update=last.opcode,
                            recurrence=self.read_string(phi + 0x40), selected=self.read_string(last_value + 0x40) if admitted else None)


def compare(probe):
    roots = probe.classify_all_opcodes()
    totals, witnesses = Counter(), {}
    updates = ("increment", "add_negative", "add_zero", "add_positive", "add_register", "subtract", "overwritten", "add_memory")
    for width, initial, update, size in product(
        REGISTER_WIDTHS, ("zero_xor", "nonzero_xor", "move_zero", "move_register"), updates, (1, 2),
    ):
        result, witness = probe.recurrence(width, initial, update, size)
        totals.update(result)
        if width == 64 and size == 2 and (initial == "zero_xor" or update == "increment"):
            witnesses[f"{initial}_{update}"] = witness
    return dict(totals=dict(totals), opcode_scan=roots, witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerInductionProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
