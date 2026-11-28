"""Replay loop-body construction through the native lowering worker's scaffold return."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_RBX, UC_X86_REG_RDI, UC_X86_REG_RIP, UC_X86_REG_RSI

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_lowering_rounding import RESUME, VectorizerLoweringRoundingProbe
from .audit_intel_vectorizer_opcode_tables import NativeVectorizerOpcodeTables
from .audit_intel_x86_shortening import map_ranges


PRIMITIVES = (0xAD88B8, 0xAD8A73)
SCAFFOLD_RETURN = 0x346C9F
RANGES = {
    "initialize_compiler_primitive_types": PRIMITIVES,
    "build_loop_body_from_the_plan": (0x8456D0, 0x845B7C),
    "select_packed_opcode_for_the_current_recipe": (0x842539, 0x8425A9),
    "insert_late_induction_updates": (0x33E133, 0x33E266),
    "call_scaffold_before_late_rewrites": (0x346C57, 0x346CDC),
}
CODE = (
    (0x11A000, 0x11C000), (0x2C4000, 0x2C5000), (0x337000, 0x338000), (0x33E000, 0x33F000),
    (0x4C4000, 0x4C6000), (0x520000, 0x521000), (0x537000, 0x538000), (0x542000, 0x543000), (0x824000, 0x825000),
    (0x83E000, 0x840000), (0x841000, 0x845000),
)
DATA = ((0x215BE84, 0x215BE88),)
METHODS = {
    0x1753540: 0x5421E0, 0x1753548: 0x542260, 0x17535A8: 0x2787E0,
    0x1B6E7A8: 0x83F870, 0x1B6E7B8: 0x83EDD0, 0x1B6E7D8: 0x83FB20, 0x1B6E828: 0x841D70,
    0x1B6E848: 0x843800, 0x1B6E878: 0x27F020, 0x1B6E880: 0x27F020,
    0x1BA4F40: 0x3A4030, 0x1BA4F50: 0x3A4180, 0x1BA4F58: 0x3A4300, 0x1BA4F78: 0x3A5050,
    0x1BA4FB0: 0x3A5A00, 0x1BA4FC8: 0x3A62F0, 0x1BA5008: 0x39D3D0, 0x1BA5040: 0x3A6E00,
    0x1BA5058: 0x3A7020, 0x1D9EE78: 0x846DC0, 0x1D9EE80: 0x846BB0, 0x1D9EEA8: 0x846E00,
    0x1D9EED0: 0x847220,
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0xAD88FC, "mov", "byte ptr [rbx + 0x730], 2"), (0xAD8A4E, "or", "dword ptr [rbx + 0x850], 0x2000"),
        (0xAD8A69, "or", "dword ptr [rbx + 0x868], 0x4000"),
        (0x84254A, "call", "qword ptr [rax + 0x348]"), (0x8425A3, "call", "qword ptr [rax + 0x350]"),
        (0x33E1DD, "call", "0x830bc0"), (0x346C9A, "call", "0x33dc90"), (0x346CD7, "call", "0x344b00"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    for slot, target in METHODS.items():
        assert unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + target,)
    return dict(ranges=ranges, builder_methods=METHODS,
                support={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                         for start, end in (*CODE, *DATA)},
                fixtures=["register count supplied at the same native boundary as the rounding audit",
                          "native primitive type and x86 opcode-table initialization",
                          "stop after body construction, before late rewrites"])


class VectorizerLoweringBodyProbe(NativeVectorizerOpcodeTables, VectorizerLoweringRoundingProbe):
    def __init__(self, image):
        super().__init__(image)
        self.install_opcode_table_code(image)
        map_ranges(self.machine, image, (*RANGES.values(), *CODE), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
        for slot, target in METHODS.items():
            map_ranges(self.machine, image, ((slot, slot + 8),), UC_PROT_READ, reuse_pages=True)
            self.put(slot, "Q", target)

    def prepare_assembler(self, function):
        blocks = super().prepare_assembler(function)
        self.function = function
        info, = self.get(self.context + 0x3F0, "Q")
        self.initialize_opcode_tables(info)
        return blocks

    def seed_constants(self, module, context, compiler_state, immediates):
        result = super().seed_constants(module, context, compiler_state, immediates)
        compiler, = self.get(module + 0x1D0, "Q")
        for reg, value in ((UC_X86_REG_RBX, compiler_state), (UC_X86_REG_RDI, compiler), (UC_X86_REG_RSI, 0)):
            self.machine.reg_write(reg, value)
        self.machine.emu_start(*PRIMITIVES, count=1000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == PRIMITIVES[1]
        for offset, type_bits in ((0x728, 2), (0x818, 0x80D), (0x830, 0x100D), (0x848, 0x200D), (0x860, 0x400D)):
            assert self.get(compiler_state + offset, "QI") == (compiler, type_bits)
        return result

    def uses_of_counter(self, use):
        rows = super().uses_of_counter(use)
        if self.load == "VMOVSSrm":
            memory, = rows
            return (memory._replace(opcode=self.load, operands=((REGISTER, self.register_ids["XMM0"]), *memory.operands[1:])),)
        return rows

    def check_body(self, load, size, step, taken_exit):
        self.load = load
        self.machine.ctl_flush_tb()
        rounding = self.check_rounding("RBX", size, step, taken_exit)
        initial = self.pointer_vector(self.function + 0x3E0)
        before = self.describe_graph(initial, ())
        self.machine.emu_start(RESUME, SCAFFOLD_RETURN, count=400_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == SCAFFOLD_RETURN and not self.locked
        blocks = self.pointer_vector(self.function + 0x3E0)
        assert blocks[:-1] == initial and self.pointer_vector(self.function + 0x410) == blocks
        graph = self.describe_graph(blocks, ())
        vector = len(initial)
        first, join, setup, exit_index = vector - 3, vector - 2, vector - 1, vector - 4
        count, _, _, _ = before[0]
        assert graph[:exit_index] == before[:exit_index] and graph[join] == before[join]
        assert graph[exit_index] == (*before[exit_index][:3], (*before[exit_index][3], first))
        base = rounding["first_virtual_register"]
        rounded, counter, index, broadcast = ((REGISTER, base + delta) for delta in (8, 16, 20, 25))
        rax = (REGISTER, self.register_ids["RAX"])
        vector_width = rounding["width"]
        setup_suffix = (Row("MOV32ri", 0, (counter, (IMMEDIATE, 0))), Row("MOV64rr", 0, (index, rax)))
        assert graph[setup] == (count, (*rounding["setup"], *setup_suffix), ((vector, 0, 0),), (0,))
        remainder = (Row("CMP64ri32", 0, (rounded, (IMMEDIATE, 1))), Row("JCC_1", 0, ((SYMBOL, exit_index), (IMMEDIATE, 4))))
        assert graph[first] == (count, (*rounding["recurrence_entry"], *remainder), ((exit_index, 1, 0), (join, count, 0)), (vector,))
        if load == "VMOVSSrm":
            memory = before[1][1][0].operands[1:]
            body = (Row("VBROADCASTSSYrm", 0, (broadcast, *memory)),
                    Row("VMOVDQUYrr", 0, ((REGISTER, self.register_ids["YMM0"]), broadcast)))
        else:
            body = (Row("PHI", 0, ()),)
        tail = (Row("ADD32ri", 0, (counter, counter, (IMMEDIATE, vector_width))),
                Row("ADD64ri32", 0, (index, index, (IMMEDIATE, step * vector_width))),
                Row("CMP32rr", 0, (counter, rounded)), Row("JCC_1", 0, ((SYMBOL, vector), (IMMEDIATE, 4))))
        assert graph[vector] == (count, (*body, *tail), ((first, count, 0), (vector, 0, 0)), (setup, vector))
        return dict(cases=1, vector_bodies=1, broadcasts=(load == "VMOVSSrm"), zero_opcode_rows=(load == "MOV64rm"),
                    packed_moves=(load == "VMOVSSrm")), dict(load=load, loop_blocks=size, step=step, taken_exit=taken_exit,
                                                              graph=graph, width=vector_width)


def compare(probe):
    totals, witnesses = Counter(), []
    for load, size, step, taken_exit in product(("MOV64rm", "VMOVSSrm"), (1, 2), (-3, 3), (False, True)):
        counts, witness = probe.check_body(load, size, step, taken_exit)
        totals.update(counts)
        if (size, taken_exit) == (1, False):
            witnesses.append(witness)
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLoweringBodyProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
