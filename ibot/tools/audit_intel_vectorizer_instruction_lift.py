"""Replay ordinary x86 register instructions as native vectorizer values."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from .audit_intel_icp_index_vector import REGISTER
from .audit_intel_icp_live_transfer import RANGES as REGISTER_RANGES, WORD_COUNT, words
from .audit_intel_inline_clone_worker import Row
from .audit_intel_mispredict_spill_exclusions import (
    RANGES as WIDTH_RANGES, descriptor_registers, register_classes,
)
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_lift_order import START_LIFT
from .audit_intel_vectorizer_lift_state import CONSTRUCT, CONSTRUCTED, FIRST_SWEEP_END, VectorizerLiftStateProbe
from .audit_intel_x86_register_aliases import REGISTER_COUNT, decode_aliases
from .audit_intel_x86_shortening import (
    BUILDER, DESCRIPTORS, MC_INFO, OPCODE_COUNT, OPCODE_INDEX, OPCODE_TEXT, RETURN, VTABLE, map_ranges,
)


SERIAL = 0x2229338
ALIAS_TABLE, ALIAS_WORDS, WIDTHS = 0x7400000, 0x7408000, 0x740E000
RANGES = {
    "construct_value_from_decoded_instruction": (0x826000, 0x8273B4),
    "select_decoded_instruction_type": (0x825650, 0x8256E4),
    "name_instruction_value": (0x825010, 0x825650),
    "x86_is_nop": (0x39BA10, 0x39BA17),
    "x86_first_defined_register": (0x3A2ED0, 0x3A2F0D),
    "x86_value_type": (0x3A1180, 0x3A134C),
    "x86_widest_register_alias": WIDTH_RANGES["choose_widest_register_alias"],
}
METHODS = {0xF8: 0x39BA10, 0x570: 0x3A1180, 0x608: 0x30EF10, 0x668: 0x3A01C0, 0x738: 0x3A2ED0}
SUPPORT = (
    (0x308C50, 0x308C90), (0x30DFE0, 0x30E0A3), REGISTER_RANGES["aliases"],
    (0x4C12F0, 0x4C12FA), (0x36200, 0x363B2), (0x481EB0, 0x4820A5),
)
NAME_STRINGS = (0x1EDF37C, 0x1EE04D4, 0x1EE08D0, 0x1EE1060, 0x1EE15CC, 0x1F397F0)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, mnemonic, operands in (
        (0x8260A3, "call", "qword ptr [rax + 0x738]"), (0x826183, "call", "0x825650"),
        (0x82693B, "bts", "rax, rcx"), (0x826956, "mov", "r9, qword ptr [rax + r8*8]"),
        (0x826E08, "bts", "rax, rcx"), (0x826E17, "mov", "qword ptr [rax + rdi*8], r13"),
        (0x827307, "mov", "qword ptr [rax + r8*8], r12"), (0x82733B, "call", "0x825010"),
    ):
        row = instructions[address]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(address)
    base = image.OPTIONAL_HEADER.ImageBase
    for slot, target in METHODS.items():
        assert struct.unpack("<Q", read_rva(image, VTABLE + slot, 8)) == (base + target,)
    return dict(ranges=ranges, fixtures=["decoded x86 register instructions", "compiler context and alias cache storage",
                                         "runtime allocation, copy, fill, and string length",
                                         "stop after the original first lift sweep"])


class VectorizerInstructionProbe(VectorizerLiftStateProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        data = ((OPCODE_INDEX, OPCODE_INDEX + 4 * OPCODE_COUNT), (OPCODE_TEXT, OPCODE_INDEX),
                *((addr, addr + 64) for addr in NAME_STRINGS))
        map_ranges(self.machine, image, data, UC_PROT_READ, reuse_pages=True)
        for slot, target in METHODS.items():
            self.put(VTABLE + slot, "Q", target)
        self.put(BUILDER + 0x58, "Q", MC_INFO)
        self.put(MC_INFO, "3Q", DESCRIPTORS, OPCODE_INDEX, OPCODE_TEXT)
        self.machine.mem_map(SERIAL & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(ALIAS_TABLE, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(BUILDER + 0x1A8, "Q", ALIAS_TABLE)
        self.put(BUILDER + 0x1D8, "Q", WIDTHS)
        _, aliases, _ = decode_aliases(image)
        self.register_ids = {name: register for register, name in enumerate(self.names)}
        widths = bytearray(REGISTER_COUNT)
        for _, _, _, width, registers in register_classes(image):
            for register in registers:
                widths[register] = width & 255
        self.machine.mem_write(WIDTHS, bytes(widths))
        self.roots = []
        for register in range(REGISTER_COUNT):
            group = aliases[register]
            row = ALIAS_TABLE + 72 * register
            entries = ALIAS_WORDS + 8 * WORD_COUNT * register
            self.put(row, "QII", entries, WORD_COUNT, WORD_COUNT)
            self.put(entries, f"{WORD_COUNT}Q", *words(group))
            self.put(row + 64, "I", REGISTER_COUNT)
            widest = max(sorted(group), key=widths.__getitem__, default=register)
            self.roots.append(widest if widths[widest] else register)

    def prepare_instructions(self, bodies):
        edges = tuple((i + 1,) if i + 1 < len(bodies) else () for i in range(len(bodies)))
        incoming = tuple((i - 1,) if i else () for i in range(len(bodies)))
        return self.prepare_decoded_blocks(edges, incoming, bodies)

    def prepare_decoded_blocks(self, edges, incoming, bodies):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.checked_joins.clear()
        self.put(SERIAL, "I", 0)
        function, blocks = self.prepare_graph(edges, incoming, tuple(range(len(bodies))), ())
        module, context, compiler_state = self.prepare_register_context(REGISTER_COUNT)
        compiler_context, = self.get(module + 0x1D0, "Q")
        for offset in (0x6E0, 0x728, 0x818, 0x830, 0x848, 0x860):
            self.put(compiler_state + offset, "Q", compiler_context)
        info, = self.get(context + 0x3F0, "Q")
        self.put(BUILDER + 0x60, "Q", info)
        self.put(context + 0x3C8, "Q", MC_INFO)
        self.put(function + 0xA0, "Q", context)
        for block, body in zip(blocks, bodies, strict=True):
            self.write_block_code(block, body, 0)
        return function, blocks, module, context, compiler_state

    def run_native_lift(self, function, module, context, end=FIRST_SWEEP_END):
        self.run_until(CONSTRUCT, CONSTRUCTED)
        abstract, = self.get(self.stack_pointer + 0x40, "Q")
        self.put(self.stack_pointer, "Q", RETURN)
        self.run_until(START_LIFT, end, ((UC_X86_REG_RCX, abstract), (UC_X86_REG_RDX, context),
                                       (UC_X86_REG_R8, function), (UC_X86_REG_R9, module)))
        return abstract

    def row(self, opcode, location, *registers):
        return Row(opcode, location, tuple((REGISTER, self.register_ids[name]) for name in registers))

    def declared_registers(self, row):
        opcode = self.opcodes[row.opcode]
        _, _, native_defs, implicit_uses, _ = self.get(DESCRIPTORS - 32 * opcode, "3H2x2B")
        inputs = tuple(value for kind, value in row.operands if kind == REGISTER)
        implicit = descriptor_registers(self.image, opcode)
        first_def = inputs[0] if native_defs else 0
        reads = tuple(self.roots[reg] for reg in (*inputs[int(bool(first_def)):], *implicit[:implicit_uses]))
        implicit_writes = tuple(self.roots[reg] for reg in implicit[implicit_uses:])
        return first_def, reads, implicit_writes

    def check_instructions(self, bodies):
        function, blocks, module, context, compiler_state = self.prepare_instructions(bodies)
        abstract = self.run_native_lift(function, module, context)
        by_block = self.read_tree(self.get(abstract, "Q")[0])
        current = list(self.read_vector(by_block[blocks[0]] + 0x28))
        assert len(current) == REGISTER_COUNT
        all_live_in, outputs = set(), []
        counts = Counter(cases=1, blocks=len(blocks))
        for block, body in zip(blocks, bodies, strict=True):
            lifted = by_block[block]
            assert self.read_vector(lifted + 0x28) == tuple(current)
            nodes = self.read_vector(lifted + 0x10)
            decoded = tuple(row for row in body if row.opcode != "NOOP")
            assert len(nodes) == len(decoded)
            counts.update(nodes=len(nodes), skipped_nops=len(body) - len(decoded))
            code, = self.get(block, "Q")
            addresses = (code + 32 * i for i, row in enumerate(body) if row.opcode != "NOOP")
            live_in, assigned = set(), set()
            for node, row, address in zip(nodes, decoded, addresses, strict=True):
                original, reads, implicit = self.declared_registers(row)
                root = self.roots[original] if original else 0
                destinations = tuple(dict.fromkeys((*implicit, *((root,) if root else ()))))
                assert self.get(node, "B") == (0x1D,) and self.get(node + 0xE8, "B") == (0,)
                flag, = self.get(node + 4, "I")
                assert flag == (0x50000000 | len(reads))
                slots, = self.get(node - 8, "Q")
                assert self.get(node + 0x28, "Q") == (lifted,)
                assert self.get(node + 0x38, "Q") == (address,)
                assert self.get(node + 0x110, "2I") == (root, original)
                assert self.get(node + 8, "Q") == (compiler_state + (self.expected_type(original) if original else 0x728),)
                assert self.read_vector(node + 0x1B8) == reads
                assert self.get(node + 0x160, "2Q") == (len(reads), len(reads) - len(row.operands) + bool(original))
                assert self.read_string(node + 0xF0) == (self.names[root] if root else "")
                assert self.read_string(node + 0x118) == (self.names[implicit[-1]] if implicit else "")
                for i, reg in enumerate(reads):
                    assert self.get(slots + 32 * i, "Q")[0] == current[reg]
                serial = len(outputs) + 1
                assert self.get(node + 0x30, "Q") == (serial,)
                name = f"Inst{serial}" + (f"_{self.names[root]}" if root else "") + (
                    f"_{self.names[implicit[-1]]}" if implicit else ""
                )
                assert self.read_string(node + 0x40) == name
                live_in.update(set(reads) - assigned)
                for reg in destinations:
                    current[reg] = node
                    assigned.add(reg)
                counts.update(operand_links=len(reads), register_writes=len(destinations))
                outputs.append(dict(opcode=row.opcode, name=name, reads=[self.names[reg] for reg in reads],
                                    writes=[self.names[reg] for reg in destinations]))
            assert self.read_vector(lifted + 0x40) == tuple(current)
            for offset, expected in ((0x98, assigned), (0xE0, live_in)):
                storage, = self.get(lifted + offset, "Q")
                assert self.get(storage, f"{WORD_COUNT}Q") == words(expected)
            all_live_in.update(live_in)
        storage, = self.get(abstract + 0x140, "Q")
        assert self.get(storage, f"{WORD_COUNT}Q") == words(all_live_in)
        assert self.get(SERIAL, "I") == (len(outputs),)
        return counts, outputs


def compare(probe):
    totals = Counter()
    families = (
        (8, ("AL", "CL", "DL"), ("R8B", "R9B", "R10B")),
        (16, ("AX", "CX", "DX"), ("R8W", "R9W", "R10W")),
        (32, ("EAX", "ECX", "EDX"), ("R8D", "R9D", "R10D")),
        (64, ("RAX", "RCX", "RDX"), ("R8", "R9", "R10")),
    )
    nop = probe.row("NOOP", 0x100)
    for (width, low, high), reverse, split, same_source, skip_nop in product(
        families, (False, True), (False, True), (False, True), (False, True),
    ):
        first, second = (high, low) if reverse else (low, high)
        move = probe.row(f"MOV{width}rr", 0x110, first[0], second[1])
        add = probe.row(f"ADD{width}rr", 0x120, first[1], first[1], first[0])
        xor = probe.row(f"XOR{width}rr", 0x130, second[1], first[0], first[0] if same_source else second[2])
        prefix = (nop, move) if skip_nop else (move,)
        result, _ = probe.check_instructions((prefix, (add, xor)) if split else ((*prefix, add, xor),))
        totals.update(result)
    bodies = ((nop, probe.row("MOV32rr", 0x140, "EAX", "ECX"), probe.row("CQO", 0x150)),
              (probe.row("ADD64rr", 0x160, "RCX", "RCX", "RDX"), probe.row("MOV64rr", 0x170, "RBX", "RAX")))
    result, witness = probe.check_instructions(bodies)
    totals.update(result)
    return dict(totals=dict(totals), witness=witness)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerInstructionProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
