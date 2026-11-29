"""Encode the repaired native caller with short and widened local branches."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import capstone
from capstone.x86_const import X86_OP_IMM
import pefile

from ibot.reference.x86_relaxation import fixup_needs_relaxation, widened_branch, x86_nop_padding
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_vectorizer_driver_return import VectorizerDriverReturnProbe
from .audit_intel_vectorizer_relocated_calls import row_symbol
from .audit_intel_x86_emission import EXPRESSION, RANGES as ENCODER_RANGES, BranchFixup, EmissionProbe


BASE = 0x2000
EXTERNAL_ADDRESSES = (0x10000, 0x18000)
ALIGNMENTS = (1, 64)
LOCAL_BRANCHES = ("JMP_1", "JCC_1", "JMP_4", "JCC_4")
RANGES = {role: ENCODER_RANGES[role] for role in ("fixup_needs_relaxation", "relax_instruction", "fixup_byte_stores")}


def observe(path, image):
    _, ranges = observe_instruction_ranges(path, image, RANGES)
    return dict(ranges=ranges, fixtures=["same caller returned by the original driver and repaired by the native worker",
                                         "physical block order and caller-to-helper symbols from the prior replays",
                                         "two fixture placements with one-byte and 64-byte block alignment",
                                         "original x86 encoder, relaxation checks, and fixup writer"])


def set_row(encoder, opcodes, row):
    operands = tuple((kind, EXPRESSION if kind == SYMBOL else value) for kind, value in row.operands)
    encoder.set_instruction(opcodes[row.opcode], operands)


def block_addresses(encoded, alignment):
    address = BASE
    starts = []
    for block in encoded:
        address = (address + alignment - 1) & -alignment
        starts.append(address)
        address += sum(len(data) for _, data, _ in block)
    return tuple(starts)


def place_blocks(probe, encoder, rows, labels, alignment):
    encoded = []
    for block in rows:
        encoded.append([])
        for row in block:
            set_row(encoder, probe.opcodes, row)
            encoded[-1].append((row, *encoder.encode()))
    limit = 1 + sum(row.opcode in LOCAL_BRANCHES for block in rows for row in block)
    for _ in range(limit):
        starts = block_addresses(encoded, alignment)
        widened = 0
        for address, block in zip(starts, encoded, strict=True):
            for index, (row, data, fixup) in enumerate(block):
                if row.opcode in ("JMP_1", "JCC_1"):
                    assert fixup == BranchFixup(6, 1, -1)
                    target = starts[labels[row_symbol(probe, row)]]
                    delta = target - address - len(data)
                    set_row(encoder, probe.opcodes, row)
                    assert encoder.encode() == (data, fixup) and encoder.may_relax()
                    needs_long = encoder.needs_relaxation(delta, True)
                    assert needs_long == fixup_needs_relaxation(delta, True)
                    if needs_long:
                        opcode = encoder.widen()
                        assert opcode == widened_branch(row.opcode, mode_bits=64)
                        block[index] = (row._replace(opcode=opcode), *encoder.encode())
                        widened += 1
                address += len(data)
        if not widened:
            return starts, encoded
    raise AssertionError("Branch relaxation did not converge")


def write_layout(probe, encoder, decoder, starts, encoded, labels, helpers, successors):
    output, bindings = bytearray(), []
    for index, (start, block) in enumerate(zip(starts, encoded, strict=True)):
        output.extend(x86_nop_padding(start - BASE - len(output), 2, 0))
        address = start
        local_targets = []
        for row, raw, fixup in block:
            set_row(encoder, probe.opcodes, row)
            assert encoder.encode() == (raw, fixup)
            data = raw
            if fixup:
                symbol = row_symbol(probe, row)
                if row.opcode in LOCAL_BRANCHES:
                    target = labels[symbol]
                    resolved = starts[target]
                    local_targets.append(target)
                else:
                    assert row.opcode == "CALL64pcrel32"
                    target, resolved = helpers[symbol]
                width = -fixup.addend
                value = resolved - address - len(raw)
                assert width in (1, 4) and fixup.offset + width == len(raw)
                assert fixup.kind == (6 if width == 1 else 136)
                data = encoder.apply_fixup(value)
                assert data == raw[:fixup.offset] + value.to_bytes(width, "little", signed=True)
                instruction, = decoder.disasm(data, address)
                assert instruction.size == len(data) and instruction.operands[0].type == X86_OP_IMM
                assert instruction.operands[0].imm == resolved
                bindings.append(dict(block=index, address=address, opcode=row.opcode, target=target,
                                     displacement=value, bytes=data.hex()))
            output.extend(data)
            address += len(data)
        if not block or block[-1][0].opcode not in ("RET64", "JMP_1", "JMP_4"):
            local_targets.append(index + 1)
        assert tuple(local_targets) == successors[index]
    return bytes(output), bindings


def check_caller(probe, encoder, decoder, taken_exit, alignment):
    probe.check_return(taken_exit, "VMOVSSrm")
    probe.repair_branches(probe.function)
    blocks = probe.pointer_vector(probe.function + 0x3E0)
    labels = {probe.get(block + 0x70, "Q")[0]: i for i, block in enumerate(blocks)}
    block_ids = {block: i for i, block in enumerate(blocks)}
    edges = tuple(tuple(block_ids[target] for target in probe.pointer_vector(block + 0x28)) for block in blocks)
    decoded = tuple(probe.read_block_code(block) for block in blocks)
    assert sum(row.opcode == "PHI" for block in decoded for row in block) == 2
    rows = tuple(tuple(row for row in block if row.opcode != "PHI") for block in decoded)
    source, final = (probe.calls(rows[index]) for index in (2, 8))
    assert source != final and final == probe.registered_symbol(probe.final_helper)[0]
    helpers = {source: ("source_helper", EXTERNAL_ADDRESSES[0]), final: ("final_helper", EXTERNAL_ADDRESSES[1])}
    starts, encoded = place_blocks(probe, encoder, rows, labels, alignment)
    code, bindings = write_layout(probe, encoder, decoder, starts, encoded, labels, helpers, edges)
    assert len(bindings) == 14
    assert [row["target"] for row in bindings if row["opcode"] == "CALL64pcrel32"] == ["source_helper"] * 3 + ["final_helper"] * 3
    widened = sum(row["opcode"] in ("JMP_4", "JCC_4") for row in bindings)
    return dict(taken_exit=taken_exit, alignment=alignment, block_addresses=starts, successors=edges,
                widened=widened, bytes=code.hex(), fixups=bindings)


def compare(probe, encoder):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    witnesses = [check_caller(probe, encoder, decoder, *args) for args in product((False, True), ALIGNMENTS)]
    for compact, aligned in (witnesses[:2], witnesses[2:]):
        assert 0 <= compact["widened"] < aligned["widened"] < 8
    return dict(cases=len(witnesses), widened=sum(row["widened"] for row in witnesses), witnesses=witnesses)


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
