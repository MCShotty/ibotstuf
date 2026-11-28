"""Replay the original vector-width rounding and induction adjustment."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_inline_clone_worker import Row
from .audit_intel_mispredict_spill_exclusions import register_classes
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_vectorizer_entry_values import REG_CLASS_TABLE, TYPE_OFFSETS
from .audit_intel_vectorizer_lowering_scaffold import MATERIALIZE, VectorizerLoweringScaffoldProbe
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


INSERT, INSERT_RETURN, RESUME = 0x830BC0, 0x33AE5D, 0x33DF85
RANGES = {
    "materialize_and_cache_rounded_iterations": (MATERIALIZE, 0x33AEFF),
    "use_rounded_count_for_induction_adjustment": (0x33AF20, 0x33B1A9),
    "repeat_materialization_request_in_scaffold": (0x33DF6E, RESUME),
    "scalar_remainder_builder_entry": (0x3A46A0, 0x3A4792),
    "scalar_subtract_builder_entry": (0x3A5860, 0x3A5930),
}
CODE = ((0x13E000, 0x13F000), (0x16F000, 0x170000), (0x2EE000, 0x2EF000), (0x2F1000, 0x2F2000),
        (0x3A5000, 0x3A7000), (0x3B2000, 0x3B3000))
METHODS = {VTABLE + slot: rva for slot, rva in (
    (0x1D0, 0x3A4470), (0x1D8, 0x3A46A0), (0x1E0, 0x3A4E10), (0x210, 0x3A5860), (0x230, 0x3A5F60),
)}
CLASSES = tuple(REG_CLASS_TABLE + delta for delta, _ in TYPE_OFFSETS)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x33ACA6, "jne", "0x33aef8"), (0x33AD55, "mov", "r11, qword ptr [rax + 0x1d8]"),
        (0x33ADD3, "mov", "r10, qword ptr [rax + 0x210]"), (0x33AE58, "call", "0x830bc0"),
        (0x33AE7C, "mov", "qword ptr [rbx + 0x28], rsi"), (0x33AF4C, "call", "0x33ac90"),
        (0x33B0AA, "call", "0x3496f0"), (0x33DF6E, "call", "0x33b1b0"), (0x33DF80, "call", "0x33ac90"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    for slot, rva in METHODS.items():
        assert unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + rva,)
    class_arrays = {rva: (begin, end) for rva, begin, end, _, _ in register_classes(image) if rva in CLASSES}
    assert set(class_arrays) == set(CLASSES)
    return dict(ranges=ranges, builder_methods=METHODS, register_class_arrays=class_arrays,
                support={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                         for start, end in (*CODE, *class_arrays.values())},
                fixtures=["original scaffold from the known-zero backedge control",
                          "substitute a real lifted preheader register definition for the constant count input",
                          "stop on return from the second materialization call, before loop-body lowering"])


class VectorizerLoweringRoundingProbe(VectorizerLoweringScaffoldProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, CODE, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for slot, rva in METHODS.items():
            self.put(slot, "Q", rva)
        for rva, begin, end, _, _ in register_classes(image):
            if rva in CLASSES:
                map_ranges(self.machine, image, ((begin, end),), UC_PROT_READ, reuse_pages=True)
                self.put(rva, "Q", begin)
        self.register_input = None
        self.machine.hook_add(UC_HOOK_CODE, self.record_emission, begin=INSERT, end=INSERT)

    def create_temp_label(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == self.mc_context
        uc.reg_write(UC_X86_REG_RAX, self.reserve(0x30))

    def stop_at_materialization(self, uc, address, size, data):
        recipe = uc.reg_read(UC_X86_REG_RCX)
        if self.register_input is None:
            self.recipe = recipe
            return super().stop_at_materialization(uc, address, size, data)
        assert recipe == self.recipe
        cached, = self.get(recipe + 0x28, "Q")
        self.cache_states.append(cached)
        if not cached:
            self.put(recipe + 0x20, "Q", self.register_input)

    def record_emission(self, uc, address, size, data):
        if self.register_input is None or self.get(uc.reg_read(UC_X86_REG_RSP), "Q") != (INSERT_RETURN,):
            return
        start, end, capacity = self.get(uc.reg_read(UC_X86_REG_R8), "3Q")
        assert start < end <= capacity and (end - start) % 32 == 0
        self.emissions.append(tuple(Row(name, location, operands, flags)
                                    for name, flags, location, operands in
                                    (self.instruction(at) for at in range(start, end, 32))))

    def rounding_rows(self, register, width, first):
        rax, rdx = ((REGISTER, self.register_ids[name]) for name in ("RAX", "RDX"))
        count = (REGISTER, self.register_ids[register])
        divisor, remainder, rounded = ((REGISTER, first + i) for i in (0, 4, 8))
        return (
            Row("PUSH64r", 0, (rax,)), Row("PUSH64r", 0, (rdx,)), Row("MOV32ri", 0, (rdx, (IMMEDIATE, 0))),
            Row("MOV64rr", 0, (rax, count)), Row("MOV64ri", 0, (divisor, (IMMEDIATE, width))),
            Row("DIV64r", 0, (divisor,)), Row("MOV64rr", 0, (remainder, rdx)),
            Row("POP64r", 0, (rdx,)), Row("POP64r", 0, (rax,)), Row("MOV64rr", 0, (rounded, count)),
            Row("SUB64rr", 0, (rounded, rounded, remainder)),
        )

    def check_rounding(self, register, size, step, taken_exit):
        entry_rows = () if register == "RBX" else (self.row("MOV64rr", 0x108, register, "RDI"),)
        condition = 4 if taken_exit else 5
        function, lifted, original_blocks, _ = self.run_scaffold(
            "same_value", condition, taken_exit, size, step, entry_rows=entry_rows,
        )
        assert self.machine.reg_read(UC_X86_REG_RIP) == MATERIALIZE
        value, setup = self.materialization
        assert self.get(value, "B") == (0x11,) and self.get(value + 0x18, "QI") == (1, 64)
        blocks = self.pointer_vector(function + 0x3E0)
        assert blocks[:len(original_blocks)] == original_blocks and setup == blocks[-1]
        recurrence_entry = blocks[-3]
        before = self.describe_graph(blocks, ())
        class_array = self.reserve(8 * len(CLASSES))
        class_end = class_array + 8 * len(CLASSES)
        self.put(class_array, f"{len(CLASSES)}Q", *CLASSES)
        self.put(BUILDER + 0x240, "3Q", class_array, class_end, class_end)
        block_map = self.read_tree(self.get(lifted, "Q")[0])
        self.register_input = self.read_vector(block_map[blocks[0]] + 0x10)[1 + len(entry_rows)]
        assert self.get(self.register_input, "B") == (0x1D,)
        assert self.get(self.register_input + 0x114, "I") == (self.register_ids[register],)
        emitter, = self.get(self.recipe, "Q")
        first, used = self.get(emitter + 0x28, "2Q")
        width, = self.get(self.recipe + 0xB8, "I")
        assert used == 0 and width == 8
        self.cache_states, self.emissions = [], []
        self.machine.emu_start(MATERIALIZE, RESUME, count=400_000)
        self.register_input = None
        assert self.machine.reg_read(UC_X86_REG_RIP) == RESUME
        cached, = self.get(self.recipe + 0x28, "Q")
        assert cached and self.cache_states == [0, cached] and self.machine.reg_read(UC_X86_REG_RAX) == cached
        assert self.get(emitter + 0x28, "2Q") == (first, 4)
        rows = self.rounding_rows(register, width, first)
        assert self.emissions == [rows]
        scaled = (REGISTER, first + 12)
        adjustment = Row("IMUL64rri32", 0, (scaled, (REGISTER, first + 8), (IMMEDIATE, step)))
        move = Row("MOV64rr", 0, ((REGISTER, self.register_ids["RAX"]), scaled))
        assert self.read_block_code(setup) == (*rows, adjustment)
        assert self.read_block_code(recurrence_entry) == (move,)
        block_map = self.read_tree(self.get(lifted, "Q")[0])
        for block in (setup, recurrence_entry):
            nodes = self.read_vector(block_map[block] + 0x10)
            start, end = self.get(block, "2Q")
            assert tuple(self.get(node + 0x38, "Q")[0] for node in nodes) == tuple(range(start, end, 32))
            if block == setup:
                assert cached == nodes[-2] and self.get(cached + 0x114, "I") == (first + 8,)
        after = self.describe_graph(blocks, ())
        assert self.pointer_vector(function + 0x3E0) == self.pointer_vector(function + 0x410) == blocks and not self.locked
        assert after[:-3] == before[:-3] and after[-2] == before[-2]
        assert all(old[:1] + old[2:] == new[:1] + new[2:] for old, new in zip(before, after, strict=True))
        return dict(register=register, loop_blocks=size, step=step, taken_exit=taken_exit, width=width,
                    first_virtual_register=first, setup=(*rows, adjustment), recurrence_entry=(move,), cached=True)


def compare(probe):
    totals, witnesses = Counter(), []
    for register, size, step, taken_exit in product(("RBX", "R8"), (1, 2), (-3, -1, 1, 3), (False, True)):
        witness = probe.check_rounding(register, size, step, taken_exit)
        totals.update(cases=1, rounded_counts=1, cached_reuses=1, induction_adjustments=1,
                      emitted_instructions=len(witness["setup"]) + len(witness["recurrence_entry"]))
        if not taken_exit and size == 1:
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLoweringRoundingProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
