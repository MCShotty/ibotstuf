"""Bind the Intel pass-dispatch gates to their constructor defaults."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
from typing import NamedTuple

import pefile
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RAX, X86_REG_RBP, X86_REG_RIP
from unicorn import UC_ARCH_X86, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.x86_const import UC_X86_REG_RBP, UC_X86_REG_RIP

from .audit_intel_pass_dispatch import (
    DISPATCH_END, DISPATCH_START, observe as observe_dispatch, observe_instruction_ranges, rip_target,
)
from .audit_intel_x86_shortening import map_ranges


OPTIONS_GLOBAL = 0x22502B0
DEFAULT_INITIALIZERS = {
    # Entry offset: (constructor span start, span end, name load, default value store)
    0x160: (0x653A6, 0x65411, 0x653D0, 0x653AD),
    0x168: (0x65411, 0x65478, 0x65430, 0x65418),
    0x170: (0x6545C, 0x654D1, 0x65490, 0x65478),
    0x178: (0x654D1, 0x655DE, 0x654FF, 0x6555B),
    0x180: (0x655DE, 0x65649, 0x65608, 0x655E5),
    0x188: (0x65649, 0x656A9, 0x65668, 0x65650),
    0x190: (0x656A9, 0x65710, 0x656C8, 0x656B0),
    0x198: (0x656F4, 0x65769, 0x65728, 0x65710),
    0x1A0: (0x65769, 0x657C9, 0x65788, 0x65770),
    0x1A8: (0x657C9, 0x65829, 0x657E8, 0x657D0),
    0x1F8: (0x65B89, 0x65BE9, 0x65BA8, 0x65B90),
    0x200: (0x65BE9, 0x65C49, 0x65C08, 0x65BF0),
    0x208: (0x65C49, 0x65CB0, 0x65C68, 0x65C50),
    0x210: (0x65C94, 0x65D09, 0x65CC8, 0x65CB0),
    0x228: (0x65DC9, 0x65E29, 0x65DE8, 0x65DD0),
    0x230: (0x65E29, 0x65E90, 0x65E48, 0x65E30),
    0x260: (0x66054, 0x660C9, 0x66088, 0x66070),
    0x270: (0x66129, 0x66189, 0x66148, 0x66130),
    0x278: (0x66189, 0x661E9, 0x661A8, 0x66190),
    0x360: (0x674E2, 0x675EC, 0x67510, 0x6756C),
}
RANGES = {
    "dispatcher": (DISPATCH_START, DISPATCH_END),
    "default_integer_option": (0x780B0, 0x78193),
    "default_integer_option_with_parser": (0x78E20, 0x78EFD),
    "install_option_objects": (0x67C4D, 0x67C9D),
    "construct_and_publish_global_options": (0x1FED16, 0x1FED7C),
    **{f"setting_slot_{slot:x}": bounds[:2] for slot, bounds in DEFAULT_INITIALIZERS.items()},
}
FIXTURE = 0x5500000
OPTIONS, CURRENT_OPTION, FRAME = FIXTURE, FIXTURE + 0x400, FIXTURE + 0x800


class Gate(NamedTuple):
    start: int
    admitted: int
    skipped: int
    instructions: int
    slot: int
    width: int


def settings(image, instructions):
    for site, mnemonic, operands in (
        (0x78136, "mov", "eax, dword ptr [rdi]"), (0x78138, "mov", "dword ptr [rcx + 0x30], eax"),
        (0x78EA2, "mov", "eax, dword ptr [rdi]"), (0x78EA4, "mov", "dword ptr [rcx + 0x30], eax"),
        (0x67C69, "mov", "rax, qword ptr [rbp + rsi*8 + 0x168]"),
        (0x67C88, "mov", "qword ptr [rdx + rsi*8], rax"), (0x1FED2F, "call", "0x61530"),
    ):
        instruction = instructions[site]
        assert (instruction.mnemonic, instruction.op_str) == (mnemonic, operands), hex(site)
    assert rip_target(instructions[0x1FED4A], 0) == rip_target(instructions[0x1FED67], 1)
    assert rip_target(instructions[0x1FED75], 0) == OPTIONS_GLOBAL
    defaults = {}
    for slot, (start, end, name_load, initialized) in DEFAULT_INITIALIZERS.items():
        name = image.get_string_at_rva(rip_target(instructions[name_load], 1)).decode("ascii")
        assert name.startswith("Settings::")
        body = [instructions[address] for address in sorted(instructions) if start <= address < end]
        owner = next(instruction for instruction in body if instruction.mnemonic == "lea"
                     and instruction.operands[1].type == X86_OP_MEM
                     and instruction.operands[1].mem.base == X86_REG_RBP
                     and instruction.operands[1].mem.disp == slot + 0x168)
        assert owner.operands[0].reg == body[-1].operands[0].mem.base
        assert body[-1].mnemonic == "mov" and body[-1].operands[0].mem.disp == 0
        store = instructions[initialized]
        destination, value = store.operands
        assert store.mnemonic == "mov" and destination.type == X86_OP_MEM and value.type == X86_OP_IMM
        if destination.mem.base == X86_REG_RBP:
            arg = next(instruction for instruction in body if instruction.address > name_load
                       and instruction.mnemonic == "lea" and instruction.op_str.startswith("r8, "))
            assert arg.operands[1].mem.base == X86_REG_RBP and arg.operands[1].mem.disp == destination.mem.disp
            following = instructions[arg.address + arg.size]
            if following.mnemonic.startswith("mov"):
                following = instructions[following.address + following.size]
            assert following.mnemonic == "call" and following.operands[0].imm in (0x780B0, 0x78E20)
        else:
            assert destination.mem.disp == 0x30
        defaults[slot] = dict(name=name, value=value.imm, initialized_rva=initialized, value_width=destination.size)
    return defaults


def discover_gates(instructions):
    ordered = [instruction for address, instruction in sorted(instructions.items())
               if DISPATCH_START <= address < DISPATCH_END]
    gates = []
    for index, load in enumerate(ordered[:-5]):
        if load.mnemonic != "mov" or len(load.operands) != 2:
            continue
        source = load.operands[1]
        if source.type != X86_OP_MEM or source.mem.base != X86_REG_RIP or rip_target(load, 1) != OPTIONS_GLOBAL:
            continue
        member, check = ordered[index + 1:index + 3]
        if member.mnemonic != "mov" or member.operands[1].type != X86_OP_MEM:
            continue
        pointer = member.operands[1]
        if pointer.mem.base != X86_REG_RAX or pointer.mem.disp not in DEFAULT_INITIALIZERS:
            continue
        if check.mnemonic != "cmp":
            continue
        condition, zero = check.operands
        assert condition.mem.base == member.operands[0].reg and condition.mem.disp == 0x30 and zero.imm == 0
        branch_index = next(i for i in range(index + 3, index + 6) if ordered[i].mnemonic == "je")
        branch = ordered[branch_index]
        gates.append(Gate(load.address, branch.address + branch.size, branch.operands[0].imm,
                          branch_index - index + 1, pointer.mem.disp, condition.size))
    assert len(gates) == 21
    return gates


class GateProbe:
    def __init__(self, image):
        self.machine = Uc(UC_ARCH_X86, UC_MODE_64)
        map_ranges(self.machine, image, (RANGES["dispatcher"],), UC_PROT_READ | UC_PROT_EXEC)
        for page in (FIXTURE, OPTIONS_GLOBAL & -0x1000):
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(OPTIONS_GLOBAL, struct.pack("<Q", OPTIONS))
        self.machine.reg_write(UC_X86_REG_RBP, FRAME)

    def admitted(self, gate, value):
        self.machine.mem_write(OPTIONS + gate.slot, struct.pack("<Q", CURRENT_OPTION))
        self.machine.mem_write(CURRENT_OPTION + 0x30, struct.pack("<I", value))
        self.machine.emu_start(gate.start, 0, count=gate.instructions)
        position = self.machine.reg_read(UC_X86_REG_RIP)
        assert position in (gate.admitted, gate.skipped)
        return position == gate.admitted


def compare(image, gates, defaults, sites):
    probe = GateProbe(image)
    matched = defaultdict(list)
    dispatch = []
    for site in sites:
        call, = site["invocation_rvas"]
        group = [gate for gate in gates if gate.admitted <= call < gate.skipped]
        assert len(group) <= 1
        gate = group[0] if group else None
        pass_name = site["rtti"].split("@", 1)[0][4:]
        row = dict(pass_name=pass_name, call_rva=call)
        if gate:
            info = defaults[gate.slot]
            admitted = probe.admitted(gate, info["value"])
            matched[gate].append(pass_name)
            row.update(setting=info["name"], gate_rva=gate.start, enabled_by_default=admitted)
        else:
            assert pass_name == "FixupBranches"
            row.update(setting=None, enabled_by_default=True)
        dispatch.append(row)
    assert len(matched) == len(gates)
    assert [names for names in matched.values() if len(names) > 1] == [["AngelFireMAPAdder", "ReorderData"]]
    observations = 0
    for gate in gates:
        assert gate.width == defaults[gate.slot]["value_width"]
        for value in (0, 1, 2, 0xFF, 0x100, 0x10000, 0x80000000, 0xFFFFFFFF):
            expected = value & ((1 << (gate.width * 8)) - 1) != 0
            assert probe.admitted(gate, value) == expected, (gate, value)
            observations += 1
    return dispatch, dict(gate_cases=observations, pass_sites=len(dispatch),
                          default_enabled=sum(row["enabled_by_default"] for row in dispatch))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    original_dispatch = observe_dispatch(args.dll)
    image = pefile.PE(str(args.dll), fast_load=True)
    instructions, ranges = observe_instruction_ranges(args.dll, image, RANGES)
    defaults = settings(image, instructions)
    gates = discover_gates(instructions)
    dispatch, comparison = compare(image, gates, defaults, original_dispatch["pass_sites"])
    result = dict(sha256=original_dispatch["sha256"], ranges=ranges, defaults=defaults, gates=[g._asdict() for g in gates],
                  dispatch=dispatch, comparison=comparison)
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
