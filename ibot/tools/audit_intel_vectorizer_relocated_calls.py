"""Verify native call and RIP-relative fixups on the returned vectorizer graph."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
import pefile

from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_driver_return import VectorizerDriverReturnProbe
from .audit_intel_x86_emission import EXPRESSION, RANGES as ENCODER_RANGES, BranchFixup, EmissionProbe


RANGES = {"replace_the_packed_call_symbol": (0x841FEB, 0x84204E),
          "record_a_native_pc_relative_fixup": ENCODER_RANGES["emit_symbol_fixup"]}
LAYOUTS = {
    "forward": (0x1000, 0x2000, 0x4000, 0x6000, 0x8000),
    "backward": (0x6000, 0x8000, 0x2000, 0x4000, 0x1000),
}
LITERAL_FIXUPS = {"MOV64rm": 129, "VMOVSSrm": 128, "VBROADCASTSSYrm": 128}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x842016, "mov", "rsi, qword ptr [rax + 0x950]"), (0x84201D, "call", "0x11da90"),
        (0x842032, "call", "rsi"), (0x842049, "call", "0x831270"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["scalar and packed call rows from the completed native driver",
                                         "original helper and generated helper with a shared RIP-relative literal",
                                         "fixture addresses for forward and backward signed displacements",
                                         "native x86 encoder and native fixup writer"])


def row_symbol(probe, row):
    expression, = (value for kind, value in row.operands if kind == SYMBOL)
    assert probe.get(expression, "B") == (2,)
    return probe.get(expression + 0x10, "Q")[0]


def emit_rows(probe, encoder, decoder, rows, start, targets):
    output, references = bytearray(), []
    for row in rows:
        address = start + len(output)
        operands = tuple((kind, EXPRESSION if kind == SYMBOL else value) for kind, value in row.operands)
        encoder.set_instruction(probe.opcodes[row.opcode], operands)
        data, fixup = encoder.encode()
        assert (fixup is not None) == any(kind == SYMBOL for kind, _ in row.operands)
        if fixup:
            symbol = row_symbol(probe, row)
            name, target = targets[symbol]
            delta = target - address - fixup.offset + fixup.addend
            assert -(1 << 31) <= delta < 1 << 31
            raw = data
            data = encoder.apply_fixup(delta)
            assert fixup.addend == -4 and fixup.offset + 4 == len(data)
            assert data[:fixup.offset] == raw[:fixup.offset]
            instruction, = decoder.disasm(data, address)
            assert instruction.size == len(data)
            if row.opcode == "CALL64pcrel32":
                assert fixup == BranchFixup(136, 1, -4)
                operand, = instruction.operands
                assert instruction.mnemonic == "call" and operand.type == X86_OP_IMM and operand.imm == target
            else:
                assert fixup.kind == LITERAL_FIXUPS[row.opcode]
                memory, = (operand for operand in instruction.operands if operand.type == X86_OP_MEM)
                assert memory.mem.base == X86_REG_RIP and address + instruction.size + memory.mem.disp == target
            references.append(dict(offset=address - start, target=name, displacement=delta, kind=fixup.kind))
        output.extend(data)
    return dict(address=start, code=output.hex(), references=references)


def check_layout(probe, encoder, decoder, taken_exit, direction):
    probe.check_return(taken_exit, "VMOVSSrm")
    caller = probe.pointer_vector(probe.function + 0x3E0)
    source_block, = probe.pointer_vector(probe.helper + 0x3E0)
    final_block, = probe.pointer_vector(probe.final_helper + 0x3E0)
    source_call, vector_call = (probe.read_block_code(block)[:3] for block in (caller[2], caller[-1]))
    source_helper, final_helper = (probe.read_block_code(block) for block in (source_block, final_block))
    source_literal, = {row_symbol(probe, row) for row in source_helper if row.opcode == "VMOVSSrm"}
    final_literal, = {row_symbol(probe, row) for row in final_helper if row.opcode == "VBROADCASTSSYrm"}
    assert source_literal == final_literal
    source_target, final_target = (probe.calls(rows) for rows in (source_call, vector_call))
    assert final_target == probe.registered_symbol(probe.final_helper)[0]
    assert len({source_target, final_target, source_literal}) == 3
    addresses = LAYOUTS[direction]
    source_addr, final_addr, literal_addr = addresses[2:]
    targets = {source_target: ("source_helper", source_addr), final_target: ("final_helper", final_addr),
               source_literal: ("literal", literal_addr)}
    parts = (source_call, vector_call, source_helper, final_helper)
    pieces = [emit_rows(probe, encoder, decoder, rows, address, targets)
              for rows, address in zip(parts, addresses[:4], strict=True)]
    for piece, length, target in zip(pieces, (3, 3, 16, 16), ("source_helper", "final_helper", "literal", "literal"), strict=True):
        refs = piece["references"]
        assert len(refs) == length and all(row["target"] == target for row in refs)
        assert all((row["displacement"] > 0) == (direction == "forward") for row in refs)
    return dict(taken_exit=taken_exit, layout=direction, literal_address=literal_addr,
                scalar_calls=pieces[0], packed_calls=pieces[1], source_helper=pieces[2], final_helper=pieces[3])


def compare(probe, encoder):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    witnesses = [check_layout(probe, encoder, decoder, *args) for args in product((False, True), LAYOUTS)]
    kinds = {kind: encoder.fixup_type(kind) for kind in (128, 136)}
    assert kinds == {128: ("reloc_riprel_4byte", 4), 136: ("reloc_branch_4byte_pcrel", 4)}
    return dict(cases=len(witnesses), fixup_types=kinds, witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(VectorizerDriverReturnProbe(image), EmissionProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
