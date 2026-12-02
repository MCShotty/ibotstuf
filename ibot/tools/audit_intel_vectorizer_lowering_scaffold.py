"""Replay the original forward vectorizer through its first CFG and guard edits."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from struct import unpack

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_inline_multiblock import NativeInlineBlocks
from .audit_intel_loop_analysis import LoopAnalysisProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_profile_measurement import put_profile_split_cache
from .audit_intel_vectorizer_lowering_plan import VectorizerLoweringPlanProbe
from .audit_intel_x86_shortening import RETURN, VTABLE, map_ranges


MODULE, TARGET, LOWER = 0x82EFA0, 0x8306A0, 0x346770
MATERIALIZE, LAYOUT_STRING = 0x33AC90, 0x1F79A80
RANGES = {
    "initialize_abstract_module_and_target_layout": (MODULE, 0x82F0EE),
    "bind_binary_target_to_abstract_module": (TARGET, 0x83071D),
    "attempt_lowering_on_selected_loop": (LOWER, 0x346F3C),
    "split_preheader_and_build_lowering_scaffold": (0x33DC90, 0x33E461),
}
CODE = (
    (0x2BC000, 0x2BF000), (0x2C0000, 0x2C4000), (0x2E3000, 0x2E4000), (0x320000, 0x321000),
    (0x339000, 0x33E000), (0x344000, 0x345000), (0x346000, 0x34B000), (0x399000, 0x39A000),
    (0x3A4000, 0x3A5000), (0x3A7000, 0x3A8000), (0x3AE000, 0x3AF000), (0x482000, 0x483000),
    (0x4F0000, 0x4F1000), (0x535000, 0x536000), (0x538000, 0x539000), (0x53F000, 0x540000),
    (0x541000, 0x542000), (0x552000, 0x553000), (0x558000, 0x559000), (0x613000, 0x618000),
    (0x828000, 0x82A000), (0x82E000, 0x82F000), (0x831000, 0x832000), (0x845000, 0x849000),
)
DATA = (
    (0x1B6E8F0, 0x1B6E900), (0x1EE08C0, 0x1EE08C2), (0x1EE2000, 0x1EE3000), (0x1F158D0, 0x1F158DB),
    (0x1F38000, 0x1F39000), (LAYOUT_STRING, LAYOUT_STRING + 0x26), (0x21D2570, 0x21D2600),
)
GENERATED_NAMES = {
    0x1EE5BE0: "vector.body", 0x1EF5040: "index.next", 0x1F247D0: "Initial VPlan",
    0x1F33A68: "middle.block", 0x1F384B0: "vector.ph", 0x1F39720: "vector.latch",
}
STRINGS = tuple((address, address + 64) for address in GENERATED_NAMES)
ZERO_DATA = 0x2229338
METHODS = {
    0x1B6E8A0: 0x34B8E0, 0x1B6E8A8: 0x34B8E0, 0x1B6E8B0: 0x34B900, 0x1B6E8C0: 0x28D1D0,
    VTABLE + 0x1A8: 0x3A3FA0, VTABLE + 0x1B8: 0x3A4040, VTABLE + 0x2F8: 0x3A7140,
    VTABLE + 0x900: 0x3AE060, 0x1EC5B58: 0x2C1E10,
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x82F095], 1) == LAYOUT_STRING
    layout = image.get_string_at_rva(LAYOUT_STRING).decode("ascii")
    assert layout == "e-m:w-i64:64-f80:128-n8:16:32:64-S128"
    for address, name in GENERATED_NAMES.items():
        assert image.get_string_at_rva(address) == name.encode("ascii")
    for site, mnemonic, operands in (
        (0x82F0C8, "call", "0x616190"), (0x8306D1, "call", "qword ptr [rdx + 0x2f8]"),
        (0x34685A, "call", "0x83de80"), (0x3468F2, "call", "0x848fd0"),
        (0x346AA6, "call", "0x344010"), (0x346AC3, "call", "0x33cf80"),
        (0x346C9A, "call", "0x33dc90"), (0x33DF01, "call", "0x2c52a0"),
        (0x33DF24, "call", "0x2c52a0"), (0x33DF46, "call", "0x33a9a0"), (0x33DF6E, "call", "0x33b1b0"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    for slot, callee in METHODS.items():
        assert unpack("<Q", read_rva(image, slot, 8)) == (image.OPTIONAL_HEADER.ImageBase + callee,)
    section = image.get_section_by_rva(ZERO_DATA)
    offset = ZERO_DATA - section.VirtualAddress
    assert section.SizeOfRawData <= offset and offset + 4 <= section.Misc_VirtualSize
    return dict(ranges=ranges, layout=layout, generated_names=GENERATED_NAMES, fixture_methods=METHODS,
                zero_initialized_data=ZERO_DATA,
                support={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                         for start, end in (*CODE, *DATA, *STRINGS)},
                fixtures=["decoded and lifted loops supplied to the original lowering routine",
                          "original module and layout initialization, with fixture compiler type caches",
                          "assembler storage, temporary labels, uncontended locks, and allocation services",
                          "stop at the first value materialization after native CFG edits"])


class VectorizerLoweringScaffoldProbe(NativeInlineBlocks, VectorizerLoweringPlanProbe):
    native_layout = True
    module_size = 0x1E8
    fill = LoopAnalysisProbe.fill

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, CODE, UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (*DATA, *STRINGS), UC_PROT_READ, reuse_pages=True)
        self.install_native_blocks(image)
        for slot, callee in METHODS.items():
            map_ranges(self.machine, image, ((slot, slot + 8),), UC_PROT_READ, reuse_pages=True)
            self.put(slot, "Q", callee)
        page = ZERO_DATA & -4096
        if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
            self.machine.mem_map(page, 4096, UC_PROT_READ)
        self.put(ZERO_DATA, "I", 0)
        self.materialization = None
        self.machine.hook_add(UC_HOOK_CODE, self.stop_at_materialization, begin=MATERIALIZE, end=MATERIALIZE)

    def prepare_register_context(self, count):
        module, context, compiler_state = super().prepare_register_context(count)
        compiler, = self.get(module + 0x1D0, "Q")
        assert self.call(MODULE, ((UC_X86_REG_RCX, module), (UC_X86_REG_RDX, compiler)), count=300_000) == module
        self.call(TARGET, ((UC_X86_REG_RCX, module), (UC_X86_REG_RDX, context)), count=20_000)
        target, = self.get(module + 0x1E0, "Q")
        assert self.get(target + 0x20, "Q") == (module,) and self.get(module + 0x1D0, "Q") == (compiler,)
        rows, size = self.get(module + 0x50, "QI")
        assert tuple(self.get(rows + i * 8, "I")[0] for i in range(size)) == (1, 8, 16, 32, 64)
        return module, context, compiler_state

    def stop_at_materialization(self, uc, address, size, data):
        recipe = uc.reg_read(UC_X86_REG_RCX)
        value, = self.get(recipe + 0x20, "Q")
        self.materialization = value, uc.reg_read(UC_X86_REG_RDX)
        uc.emu_stop()

    def prepare_assembler(self, function):
        self.context, = self.get(function + 0xA0, "Q")
        self.mc_context, asm_info, expressions = (self.reserve(n) for n in (0x800, 0x40, 0x2000))
        self.new_labels = []
        self.put(self.mc_context + 0xB8, "Q", asm_info)
        self.put(self.mc_context + 0xE8, "2Q", expressions, expressions + 0x2000)
        self.put(self.context + 0x360, "Q", self.mc_context)
        blocks = self.pointer_vector(function + 0x3E0)
        layout, fragments, fragment = (self.reserve(n) for n in (0x100, 8, 0x20))
        self.put(layout, f"{len(blocks)}Q", *blocks)
        self.put(function + 0x410, "Q2I", layout, len(blocks), 32)
        self.put(function + 0x400, "Q2I", fragments, 1, 1)
        self.put(fragments, "Q", fragment)
        self.put(fragment, "Q", function + 0x400)
        self.put(fragment + 0x10, "I", len(blocks))
        for i, block in enumerate(blocks):
            self.put(block + 0xA0, "2I", i, i)
        labels = tuple(self.get(block + 0x70, "Q")[0] for block in blocks)
        put_profile_split_cache(self, function + 0x2A8, labels, blocks)
        return blocks

    def run_scaffold(self, operand, condition, taken_exit, size, step, *, entry_rows=()):
        entry_rows = (self.row("MOV64rr", 0x104, "RBX", "RCX"), *entry_rows)
        module, _, backend, loop, lifted = self.prepare_plan_loop(
            operand, condition, taken_exit, size, step, "linear", entry_rows=entry_rows,
        )
        function, = self.get(lifted + 0x190, "Q")
        original_blocks = self.prepare_assembler(function)
        original = self.describe_graph(original_blocks, ())
        pass_state, cache = self.reserve(0x40), self.reserve(0x28)
        self.put(pass_state + 0x20, "2Q", backend, cache)
        self.put(cache + 0x18, "2Q", backend, module)
        self.put(self.stack_pointer, "Q", RETURN)
        self.put(self.stack_pointer + 0x28, "Q", 0)
        self.materialization = None
        registers = ((UC_X86_REG_RSP, self.stack_pointer), (UC_X86_REG_RCX, pass_state),
                     (UC_X86_REG_RDX, loop), (UC_X86_REG_R8, module), (UC_X86_REG_R9, 0))
        for register, value in registers:
            self.machine.reg_write(register, value)
        self.machine.emu_start(LOWER, RETURN, count=1_000_000)
        return function, lifted, original_blocks, original

    def check_scaffold(self, operand, condition, taken_exit, size, step):
        function, _, original_blocks, original = self.run_scaffold(operand, condition, taken_exit, size, step)
        blocks = self.pointer_vector(function + 0x3E0)
        assert self.pointer_vector(function + 0x410) == blocks and not self.locked
        assert blocks[:len(original_blocks)] == original_blocks
        graph = self.describe_graph(blocks, ())
        staged = operand == "same_value" and condition == (4 if taken_exit else 5)
        assert bool(self.materialization) == staged
        if not staged:
            assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN and self.machine.reg_read(UC_X86_REG_RAX) & 255 == 0
            assert graph == original and not self.new_labels
            return dict(cases=1, rejected=1), dict(staged=False, graph=graph)
        assert self.machine.reg_read(UC_X86_REG_RIP) == MATERIALIZE
        start = len(original_blocks)
        assert len(blocks) == start + 3 and len(self.new_labels) == 3
        assert tuple(self.get(block + 0x70, "Q")[0] for block in blocks[start:]) == tuple(self.new_labels)
        first, join, setup = start, start + 1, start + 2
        count, body, _, incoming = original[0]
        guard = (
            Row("CMP64ri32", 0, ((REGISTER, 0), (IMMEDIATE, 8))),
            Row("JCC_1", 0, ((SYMBOL, join), (IMMEDIATE, 6))),
        )
        assert graph[0] == (count, (*body, *guard), ((join, 0, 0), (setup, 0, 0)), incoming)
        loop_count, loop_code, exits, predecessors = original[1]
        assert graph[1] == (loop_count, loop_code, exits, (*(i for i in predecessors if i != 0), join))
        assert graph[2:start] == original[2:]
        assert graph[start:] == ((count, (), ((join, count, 0),), (setup,)),
                                 (count, (), ((1, count, 0),), (first, 0)),
                                 (count, (), ((first, count, 0),), (0,)))
        value, target = self.materialization
        assert target == blocks[setup] and self.get(value, "B") == (0x11,)
        assert self.get(value + 0x18, "QI") == (1, 64)
        return dict(cases=1, staged=1, created_blocks=3, guards=1), dict(staged=True, graph=graph,
                                                                       guard_width=8, materialization_value=1)


def compare(probe):
    cases = (("same_value", 5, False), ("same_value", 4, True), ("literal", 5, False), ("same_value", 4, False))
    totals, witnesses = Counter(), []
    for (operand, condition, taken_exit), size, step in product(cases, (1, 2), (-1, 1)):
        result, witness = probe.check_scaffold(operand, condition, taken_exit, size, step)
        totals.update(result)
        if step == 1:
            witnesses.append(dict(comparison=operand, condition=condition, taken_exit=taken_exit, loop_blocks=size, **witness))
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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerLoweringScaffoldProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
