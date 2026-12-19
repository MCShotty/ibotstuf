"""Audit the pass driver in the Intel 1.0.10072.1125 reference DLL."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RBP, X86_REG_RIP
import pefile


REFERENCE_SHA256 = "a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1"
DISPATCH_START = 0x175EF0
DISPATCH_END = 0x1773EA
PASS_BASE_TYPE = b".?AVBinaryFunctionPass@bolt@llvm@@"


def read_rva(pe, rva, size):
    data = pe.get_data(rva, size)
    if len(data) != size:
        raise ValueError(f"Incomplete PE data at RVA {rva:#x}")
    return data


def rip_target(instruction, index):
    operand = instruction.operands[index]
    if operand.type != X86_OP_MEM or operand.mem.base != X86_REG_RIP:
        raise ValueError(f"Expected RIP-relative operand at {instruction.address:#x}")
    return instruction.address + instruction.size + operand.mem.disp


def pass_table(pe, relocations, rva):
    prefix = rva - 8
    section = pe.get_section_by_rva(prefix)
    if section is None or section.Name.rstrip(b"\0") != b".rdata" or prefix not in relocations:
        return None
    image_base = pe.OPTIONAL_HEADER.ImageBase
    locator = struct.unpack("<Q", read_rva(pe, prefix, 8))[0] - image_base
    if locator < section.VirtualAddress or not section.contains_rva(locator + 23):
        return None
    signature, subobject, _, descriptor, hierarchy, self_rva = struct.unpack(
        "<6I", read_rva(pe, locator, 24)
    )
    if signature != 1 or subobject != 0 or self_rva != locator:
        return None
    _, _, count, base_array = struct.unpack("<4I", read_rva(pe, hierarchy, 16))
    if not 0 < count <= 64:
        return None
    names = []
    for (base_descriptor,) in struct.iter_unpack("<I", read_rva(pe, base_array, 4 * count)):
        type_info = struct.unpack("<I", read_rva(pe, base_descriptor, 4))[0]
        names.append(pe.get_string_at_rva(type_info + 16))
    if PASS_BASE_TYPE not in names:
        return None
    slot_address = rva + 0x20
    assert slot_address in relocations, hex(slot_address)
    run_function = struct.unpack("<Q", read_rva(pe, slot_address, 8))[0] - image_base
    assert pe.get_section_by_rva(run_function).Name.rstrip(b"\0") == b".text"
    return dict(
        rtti=pe.get_string_at_rva(descriptor + 16).decode("ascii"),
        vtable_rva=rva,
        run_method_rva=run_function,
    )


def original_instruction_check(path, image_base, instructions):
    first = instructions[0].address
    last = instructions[-1].address + instructions[-1].size
    args = [
        "objdump", "-d", "--insn-width=16",
        f"--start-address={image_base + first:#x}",
        f"--stop-address={image_base + last:#x}", str(path),
    ]
    listing = subprocess.check_output(args, text=True)
    fields = re.findall(r"(?m)^\s*([0-9a-f]+):\s*((?:[a-f0-9]{2} )+)", listing)
    observed = [(int(address, 16) - image_base, bytes.fromhex(raw)) for address, raw in fields]
    expected = [(inst.address, bytes(inst.bytes)) for inst in instructions]
    if observed != expected:
        raise ValueError(f"GNU objdump and Capstone disagree at RVA {first:#x}")
    return len(observed)


def observe_instruction_ranges(path, image, ranges):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    indexed = {}
    evidence = {}
    for role, (start, end) in ranges.items():
        code = read_rva(image, start, end - start)
        instructions = list(decoder.disasm(code, start))
        if b"".join(bytes(i.bytes) for i in instructions) != code:
            raise ValueError(f"Incomplete Capstone instruction range {role} at {start:#x}")
        indexed.update((i.address, i) for i in instructions)
        evidence[role] = dict(
            start_rva=start, end_rva=end, sha256=hashlib.sha256(code).hexdigest(),
            instructions=original_instruction_check(
                path, image.OPTIONAL_HEADER.ImageBase, instructions,
            ),
        )
    return indexed, evidence


def virtual_invocation(instructions, construction, limit):
    """Match a reload of the same pass object and its virtual run slot."""
    object_load = instructions[construction - 2]
    local = object_load.operands[1]
    assert object_load.mnemonic == "mov" and object_load.op_str.startswith("rcx, ")
    assert local.type == X86_OP_MEM and local.mem.base == X86_REG_RBP
    for index in range(construction + 4, limit):
        if bytes(instructions[index].bytes) != b"\xff\x50\x20":
            continue
        window = [bytes(i.bytes) for i in instructions[index - 3:index]]
        if window != [bytes(object_load.bytes), b"\x48\x8b\x01", b"\x48\x8d\x55\xc8"]:
            continue
        # Confirm no intervening instruction writes or takes the address
        # of that frame slot before this reload.
        for i in instructions[construction + 1:index - 3]:
            for op in i.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RBP and op.mem.disp == local.mem.disp:
                    assert i.mnemonic != "lea" and not (op.access & capstone.CS_AC_WRITE)
        yield instructions[index].address


def observe(path):
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    image.parse_data_directories(directories=[0, 3, 5])
    owner_bounds = {
        (f.struct.BeginAddress, f.struct.EndAddress) for f in image.DIRECTORY_ENTRY_EXCEPTION
    }
    assert (DISPATCH_START, DISPATCH_END) in owner_bounds
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    body = read_rva(image, DISPATCH_START, DISPATCH_END - DISPATCH_START)
    instructions = list(decoder.disasm(body, DISPATCH_START))
    assert b"".join(bytes(i.bytes) for i in instructions) == body
    relocations = {
        item.rva for block in image.DIRECTORY_ENTRY_BASERELOC
        for item in block.entries if item.type == 10
    }
    cases = []
    for index, inst in enumerate(instructions[:-1]):
        # This build's pass constructors load the vtable into RAX and
        # immediately store it on the newly allocated object at RCX.
        if inst.mnemonic != "lea" or not inst.op_str.startswith("rax, "):
            continue
        if bytes(instructions[index + 1].bytes) != b"\x48\x89\x01":
            continue
        if inst.operands[1].type != X86_OP_MEM or inst.operands[1].mem.base != X86_REG_RIP:
            continue
        row = pass_table(image, relocations, rip_target(inst, 1))
        if row is not None:
            cases.append((index, dict(row, construction_rva=inst.address)))

    for (index, row), (limit, _) in zip(cases, cases[1:] + [(len(instructions), None)]):
        sites = [
            instruction.address for instruction in instructions[index + 1:limit]
            if instruction.mnemonic == "call"
            and instruction.operands[0].type == X86_OP_IMM
            and instruction.operands[0].imm == row["run_method_rva"]
        ]
        row["invocation_kind"] = "direct" if sites else "vtable_slot_4"
        row["invocation_rvas"] = sites or list(virtual_invocation(instructions, index, limit))
        assert len(row["invocation_rvas"]) == 1, row
    assert len(cases) == 23

    normalizations = [row for _, row in cases if row["rtti"] == ".?AVNormalizeCFG@bolt@llvm@@"]
    assert [row["invocation_rvas"] for row in normalizations] == [[0x176611], [0x176E83]]
    sites = {inst.address: index for index, inst in enumerate(instructions)}
    gates = []
    for gate_rva, call_rva in ((0x1765C1, 0x176611), (0x176E33, 0x176E83)):
        start = sites[gate_rva]
        load, member, check, skip = instructions[start:start + 4]
        assert member.op_str == "rcx, qword ptr [rax + 0x1f8]"
        assert check.mnemonic == "cmp" and check.op_str == "dword ptr [rcx + 0x30], 0"
        assert skip.mnemonic == "je" and skip.operands[0].imm > call_rva
        gates.append(dict(
            rva=gate_rva, settings_pointer_rva=rip_target(load, 1),
            entry_offset=0x1F8, value_offset=0x30, value_bits=32,
            skip_target_rva=skip.operands[0].imm,
        ))
    assert gates[0]["settings_pointer_rva"] == gates[1]["settings_pointer_rva"]
    return dict(
        sha256=digest, image_base=image.OPTIONAL_HEADER.ImageBase,
        exports=[dict(ordinal=x.ordinal, name=x.name.decode() if x.name else None, rva=x.address)
                 for x in image.DIRECTORY_ENTRY_EXPORT.symbols],
        dispatcher=dict(start_rva=DISPATCH_START, end_rva=DISPATCH_END,
                        sha256=hashlib.sha256(body).hexdigest(),
                        independently_decoded_instructions=original_instruction_check(
                            path, image.OPTIONAL_HEADER.ImageBase, instructions
                        )),
        pass_sites=[row for _, row in cases], normalization_gates=gates,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(observe(args.dll), indent=2) + "\n")


if __name__ == "__main__":
    main()
