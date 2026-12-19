"""Replay native scalar-evolution setup before vector loop lowering."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R12, UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
)

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_inline_clone_worker import ALIGNED_ALLOCATE, Row
from .audit_intel_inline_traversal import ALLOCATION_FREE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_entry_values import STRLEN
from .audit_intel_vectorizer_lift_order import MEMSET
from .audit_intel_vectorizer_loop_outputs import VectorizerLoopOutputProbe
from .audit_intel_x86_shortening import MASK64, RETURN, map_ranges


ANALYZE, BACKEND, LOOP_STATE = 0x83DF00, 0x4EDA00, 0x51CF60
RECORD, UNRECOGNIZED, CALLOC = 0x83E146, 0x83E1D3, 0x1706DC0
BACKEND_VTABLE = 0x1B6E718
RANGES = {
    "collect_lowering_recurrences": (ANALYZE, 0x83E5AA),
    "find_recurrence_expression_and_build_record": (0x115E0B0, 0x115E572),
    "initialize_expression_builder": (BACKEND, 0x4EDD54),
    "initialize_loop_expression_state": (LOOP_STATE, 0x51D0A4),
}
CODE = (
    (0x172000, 0x173000), (0x277000, 0x278000), (0x27B000, 0x27C000), (0x280000, 0x284000),
    (0x28D000, 0x28E000), (0x291000, 0x292000), (0x2AA000, 0x2AC000), (0x2AF000, 0x2B0000),
    (0x2B4000, 0x2B5000), (0x2BF000, 0x2C0000), (0x2D1000, 0x2D2000), (0x308000, 0x309000),
    (0x338000, 0x339000), (0x34B000, 0x34D000), (0x3A2000, 0x3A4000), (0x3B8000, 0x3B9000),
    (0x3BA000, 0x3BB000), (0x451000, 0x453000), (0x455000, 0x456000), (0x45D000, 0x45F000),
    (0x484000, 0x485000), (0x489000, 0x48A000), (0x491000, 0x492000), (0x4AE000, 0x4B0000),
    (0x4EB000, 0x4F0000), (0x4F7000, 0x4F8000), (0x4FF000, 0x503000), (0x504000, 0x506000),
    (0x518000, 0x519000), (0x51B000, 0x51F000), (0x522000, 0x523000), (0x52B000, 0x52D000),
    (0x52F000, 0x532000), (0x5A1000, 0x5A3000), (0x82F000, 0x831000), (0x832000, 0x834000),
    (0x836000, 0x837000), (0x83D000, 0x83F000), (0xB1D000, 0xB1F000), (0x115E000, 0x115F000),
    (0x1706000, 0x1707000), (0x1708000, 0x1709000), (0x170A000, 0x170B000), (0x172C000, 0x172E000),
)
RELOCATED_SLOT = 0x1BF3400
DATA = (
    (0x18AC000, 0x18AE000), (0x18D4000, 0x18D5000), (0x18D7000, 0x18D8000),
    (0x18F0000, 0x18F2000), (0x18F3000, 0x18F4000), (0x1901000, 0x1902000),
    (0x1B6E8D0, 0x1B6E8F0), (RELOCATED_SLOT, RELOCATED_SLOT + 8), (0x215BE84, 0x215BE88),
)
STARTS = ("xor", "move_immediate", "move_register")
UPDATES = (("inc", 1), ("add", 1), ("add", 7), ("add", -4), ("add", 0), ("sub", 1), ("move", 0))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x83E0C3, "cmp", "byte ptr [r12 + 0x60], 0"), (0x83E103, "call", "0x115e500"),
        (0x83E11C, "call", "0x83e880"), (RECORD, "cmp", "dword ptr [rbp + 0x17], 1"),
        (UNRECOGNIZED, "cmp", "byte ptr [r13 + 0x60], 0"), (0x83E210, "call", "0x82ff60"),
        (0x83E310, "call", "0x82fc60"), (0x83E37A, "jne", "0x83e4c6"),
        (0x115E526, "call", "0x836080"), (0x115E52E, "cmp", "word ptr [rax + 0x18], 8"),
        (0x115E180, "cmp", "qword ptr [rsp + 0x30], 2"), (0x115E42F, "call", "0x83dd90"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    def hashes(spans):
        return {hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest() for start, end in spans}

    return dict(ranges=ranges, support_code=hashes(CODE), support_data=hashes(DATA),
                fixtures=["original lifted definitions from decoded loops",
                          "compiler type and integer caches and original expression-builder constructor",
                          "runtime allocation, copy, fill, and string length",
                          "call the original recurrence phase with a supplied loop and mode flag"])


class VectorizerLoweringRecurrenceProbe(VectorizerLoopOutputProbe):
    native_layout = False

    def __init__(self, image):
        super().__init__(image)
        shims = {*self.service_hooks, ALIGNED_ALLOCATE, ALLOCATION_FREE, MEMSET, STRLEN}
        retained = tuple(site for site in sorted(shims) if any(start <= site < end for start, end in CODE))
        for site in retained:
            assert self.get(site, "B") == (0xC3,)
        map_ranges(self.machine, image, CODE, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        for site in (*retained, CALLOC):
            self.machine.mem_write(site, b"\xc3")
        slot, = self.get(RELOCATED_SLOT, "Q")
        assert slot - image.OPTIONAL_HEADER.ImageBase == 0x51C130
        self.put(RELOCATED_SLOT, "Q", 0x51C130)
        self.recurrences, self.unrecognized = [], []
        for site, handler in ((CALLOC, self.allocate_array), (RECORD, self.record_recurrence),
                              (UNRECOGNIZED, self.record_unrecognized)):
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)

    def allocate_array(self, uc, address, size, data):
        count, width = (uc.reg_read(reg) for reg in (UC_X86_REG_RCX, UC_X86_REG_RDX))
        uc.reg_write(UC_X86_REG_RAX, self.reserve(max(1, count * width)))

    def record_recurrence(self, uc, address, size, data):
        self.recurrences.append((uc.reg_read(UC_X86_REG_R12), uc.reg_read(UC_X86_REG_RBX)))

    def record_unrecognized(self, uc, address, size, data):
        register, = self.get(uc.reg_read(UC_X86_REG_R12) + 0x110, "I")
        self.unrecognized.append(self.names[register])

    def initialize_backend(self, module, compiler_state, context, lifted, typed_value=0):
        backend = self.reserve(0x5C8)
        if not self.native_layout:
            self.put(module + 0x10, "Q", compiler_state)
        assert self.call(BACKEND, ((UC_X86_REG_RCX, backend), (UC_X86_REG_RDX, typed_value),
                                  (UC_X86_REG_R8, module + 0x10)), count=200_000) == backend
        self.put(backend, "Q", BACKEND_VTABLE)
        self.put(backend + 0x580, "4Q", module, 0, context, lifted)
        self.put(backend + 0x5A0, "2Q", *self.get(self.empty_set(), "2Q"))
        return backend

    def initialize_loop_state(self, backend, loop, lifted):
        state = self.reserve(0x98)
        assert self.call(LOOP_STATE, ((UC_X86_REG_RCX, state), (UC_X86_REG_RDX, backend),
                                     (UC_X86_REG_R8, loop)), count=200_000) == state
        self.put(state + 0x88, "2Q", backend, lifted)
        return state

    def prepare_recurrence(self, initial, update, step, size, use, *, initial_addend=0):
        edges = ((1,), *((i + 1,) for i in range(1, size)), (1, size + 1), ())
        incoming = tuple(tuple(i for i, successors in enumerate(edges) if target in successors) for target in range(len(edges)))
        function, blocks, module, context, compiler_state = self.prepare_decoded_blocks(edges, incoming, ((),) * len(edges))
        constants, _ = self.seed_constants(module, context, compiler_state, (step, 4, 5, initial_addend))
        rax = (REGISTER, self.register_ids["RAX"])
        if initial == "xor":
            start = self.row("XOR64rr", 0x100, "RAX", "RAX", "RAX")
        elif initial == "move_immediate":
            start = Row("MOV64ri32", 0x100, (rax, (IMMEDIATE, 5)))
        else:
            start = self.row("MOV64rr", 0x100, "RAX", "RDX")
        if update == "inc":
            last = self.row("INC64r", 0x203, "RAX", "RAX")
        elif update == "move":
            last = self.row("MOV64rr", 0x203, "RAX", "RDX")
        else:
            opcode = "SUB64ri8" if update == "sub" else "ADD64ri8"
            last = Row(opcode, 0x203, (rax, rax, (IMMEDIATE, step & MASK64)))
        bodies = [[] for _ in blocks]
        bodies[0].append(start)
        if initial_addend:
            bodies[0].append(Row("ADD64ri8", 0x108, (rax, rax, (IMMEDIATE, initial_addend & MASK64))))
        if use:
            bodies[1].extend(self.uses_of_counter("load_index"))
        bodies[size].append(last)
        for block, rows in zip(blocks, bodies, strict=True):
            self.write_block_code(block, rows, 0)
        lifted = self.run_native_lift(function, module, context, end=RETURN)
        loop = self.discover_loop(function, blocks, edges, 1, size)
        self.publish_functions(module, ((function, lifted),))
        by_block = self.read_tree(self.get(lifted, "Q")[0])
        first_value = self.read_vector(by_block[blocks[0]] + 0x10)[-1]
        last_value = self.read_vector(by_block[blocks[size]] + 0x10)[-1]
        phi, = (node for node in self.read_vector(lifted + 0xD0) if self.get(node + 0x110, "I") == (rax[1],))
        backend = self.initialize_backend(module, compiler_state, context, lifted, constants[0])
        state = self.initialize_loop_state(backend, loop, lifted)
        return module, loop, state, phi, first_value, last_value

    def replay(self, initial, update, step, size, alternate, use):
        module, loop, state, phi, first_value, last_value = self.prepare_recurrence(initial, update, step, size, use)
        analysis = self.reserve(0x68)
        self.put(analysis, "3Q", loop, module, state)
        self.put(analysis + 0x60, "B", alternate)
        self.recurrences.clear()
        self.unrecognized.clear()
        admitted = self.call(ANALYZE, ((UC_X86_REG_RCX, analysis),), count=500_000) & 255
        recognized = update == "inc" or update == "add" and step != 0
        expected = recognized or alternate or (update == "move" and not use)
        assert admitted == expected, (initial, update, step, size, alternate, use, admitted)
        assert [key for key, _ in self.recurrences] == ([phi] if recognized else [])
        assert self.get(analysis + 0x20, "I") == (int(recognized),)
        assert ("RAX" in self.unrecognized) == (not recognized)
        if recognized:
            _, descriptor = self.recurrences[0]
            initializer, count, expression, update_value = self.get(descriptor + 0x10, "QI4x2Q")
            assert count == 1 and initializer == first_value and update_value == last_value
            assert self.get(expression + 0x18, "H") == (0,)
            constant, = self.get(expression + 0x20, "Q")
            assert self.get(constant, "B") == (0x11,)
            assert self.get(constant + 0x18, "qI") == (step, 64)
        assert self.get(analysis + 0x40, "Q") == (0,) and not self.locked
        return bool(admitted), recognized, self.unrecognized.copy()


def compare(probe):
    totals, witnesses = Counter(), []
    cases = (*((initial, update, step, size, alternate, True)
               for initial, (update, step), size, alternate in product(STARTS, UPDATES, (1, 2), (False, True))),
             *((initial, "move", 0, size, False, False) for initial, size in product(STARTS, (1, 2))))
    for initial, update, step, size, alternate, use in cases:
        admitted, recognized, fallback = probe.replay(initial, update, step, size, alternate, use)
        totals.update(cases=1, admitted=admitted, records=recognized, unrecognized_phis=len(fallback),
                      accepted_without_record=admitted and not recognized)
        if size == 1 and (not alternate or initial == "xor"):
            witnesses.append(dict(initial=initial, update=update, step=step, index_use=use, alternate_mode=alternate,
                                  admitted=admitted, recorded_step=step if recognized else None, unrecognized=fallback))
    return dict(totals=dict(totals), witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLoweringRecurrenceProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
