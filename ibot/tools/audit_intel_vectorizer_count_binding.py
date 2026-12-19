"""Replay a register-valued plan input through the native vector-width guard."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R15, UC_X86_REG_RBX, UC_X86_REG_RDX, UC_X86_REG_RIP

from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_lowering_body import VectorizerLoweringBodyProbe
from .audit_intel_vectorizer_lowering_scaffold import MATERIALIZE
from .audit_intel_x86_emission import BranchFixup, EmissionProbe
from .audit_intel_x86_shortening import MASK64, RETURN


RESOLVE_COUNT = 0x845D30
RANGES = {
    "resolve_a_plan_value_by_recipe": (RESOLVE_COUNT, 0x845D60),
    "store_resolved_count_in_lowering_state": (0x33DE7B, 0x33DEA7),
    "compare_count_register_with_scaled_width": (0x33A9A0, 0x33AA86),
}
REGISTERS = {"RBX": UC_X86_REG_RBX, "R8": UC_X86_REG_R8, "R15": UC_X86_REG_R15}
COUNTS = (0, 1, 7, 8, 9, 1 << 63, MASK64)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x845D49, "call", "0x274330"), (0x845D53, "mov", "rax, qword ptr [rbx + 0x28]"),
        (0x33DE9E, "call", "0x845d30"), (0x33DEA3, "mov", "qword ptr [r14 + 0x20], rax"),
        (0x33AA03, "imul", "edx, dword ptr [r14 + 0xb8]"), (0x33AA6B, "movzx", "r9d, word ptr [rbx + 0x114]"),
        (0x33AA84, "call", "rsi"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["substitute a lifted register in the original plan's direct-value recipe",
                                        "run the original guard construction before count rounding",
                                        "execute only the two encoded guard instructions on unsigned count samples"])


class VectorizerCountBindingProbe(VectorizerLoweringBodyProbe):
    def __init__(self, image):
        super().__init__(image)
        self.machine.hook_add(UC_HOOK_CODE, self.supply_plan_value, begin=RESOLVE_COUNT, end=RESOLVE_COUNT)

    def run_native_lift(self, function, module, context, end=RETURN):
        self.abstract = super().run_native_lift(function, module, context, end=end)
        return self.abstract

    def prepare_assembler(self, function):
        blocks = super().prepare_assembler(function)
        self.preheader = blocks[0]
        return blocks

    def supply_plan_value(self, uc, address, size, data):
        assert self.bound_value is None
        recipe = uc.reg_read(UC_X86_REG_RDX)
        original, = self.get(recipe + 0x28, "Q")
        assert self.get(original, "B") == (0x11,) and self.get(original + 0x18, "QI") == (1, 64)
        preheader = self.read_tree(self.get(self.abstract, "Q")[0])[self.preheader]
        value = self.read_vector(preheader + 0x10)[self.count_definition]
        assert self.get(value, "B") == (0x1D,) and self.get(value + 0x114, "I") == (self.register_ids[self.count_register],)
        self.put(recipe + 0x28, "Q", value)
        self.bound_value = value

    def check_guard(self, register, size, taken_exit):
        self.count_register, self.bound_value, self.load = register, None, "VMOVSSrm"
        entry = () if register == "RBX" else (self.row("MOV64rr", 0x108, register, "RDI"),)
        self.count_definition = 1 + len(entry)
        function, _, original, _ = self.run_scaffold("same_value", 4 if taken_exit else 5, taken_exit, size, 1,
                                                       entry_rows=entry)
        assert self.machine.reg_read(UC_X86_REG_RIP) == MATERIALIZE and not self.locked
        blocks = self.pointer_vector(function + 0x3E0)
        assert self.bound_value and self.materialization == (self.bound_value, blocks[-1])
        assert blocks[:len(original)] == original and len(blocks) == len(original) + 3
        graph = self.describe_graph(blocks, ())
        guard = graph[0][1][-2:]
        join, setup = len(blocks) - 2, len(blocks) - 1
        assert guard == (Row("CMP64ri32", 0, ((REGISTER, self.register_ids[register]), (IMMEDIATE, 8))),
                         Row("JCC_1", 0, ((SYMBOL, join), (IMMEDIATE, 6))))
        assert graph[0][2] == ((join, 0, 0), (setup, 0, 0))
        return guard


def compare(probe):
    encoder, cpu = EmissionProbe(probe.image), Uc(UC_ARCH_X86, UC_MODE_64)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    start, target = 0x1000, 0x1020
    cpu.mem_map(start, 4096)
    taken, checked, witnesses = 0, 0, []
    for register, size, taken_exit in product(REGISTERS, (1, 2), (False, True)):
        compare_row, branch = probe.check_guard(register, size, taken_exit)
        encoder.set_instruction(probe.opcodes[compare_row.opcode], compare_row.operands)
        compare_bytes, fixup = encoder.encode()
        assert fixup is None
        encoder.set_instruction(probe.opcodes[branch.opcode], ((SYMBOL, EXPRESSION), branch.operands[1]))
        branch_bytes, fixup = encoder.encode()
        assert fixup == BranchFixup(6, 1, -1)
        fallthrough = start + len(compare_bytes) + len(branch_bytes)
        branch_bytes = encoder.apply_fixup(target - fallthrough)
        code = compare_bytes + branch_bytes
        instructions = tuple(decoder.disasm(code, start))
        assert tuple((i.mnemonic, i.op_str) for i in instructions) == (("cmp", f"{register.lower()}, 8"), ("jbe", hex(target)))
        cpu.mem_write(start, code)
        cpu.ctl_flush_tb()
        samples = []
        for count in COUNTS:
            cpu.reg_write(REGISTERS[register], count)
            cpu.emu_start(start, 0, count=2)
            chose_scalar = cpu.reg_read(UC_X86_REG_RIP) == target
            assert cpu.reg_read(UC_X86_REG_RIP) == (target if count <= 8 else fallthrough)
            taken += chose_scalar
            checked += 1
            samples.append((count, chose_scalar))
        if size == 1 and not taken_exit:
            witnesses.append(dict(register=register, instructions=code.hex(), samples=samples))
    return dict(guards=checked // len(COUNTS), count_cases=checked, scalar_bypasses=taken, setup_entries=checked - taken,
                witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerCountBindingProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
