"""Replay Intel's nested tail transfers and annotation filtering during cloning."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ

from ibot.reference.inline_cfg import copy_inline_instruction
from ibot.reference.x86_shortening import Instruction
from .audit_intel_icp_block_materialization import RANGES as OPERAND_RANGES
from .audit_intel_icp_call_candidates import RANGES as ANNOTATION_RANGES
from .audit_intel_icp_index_vector import IMMEDIATE, INPUT, MARKER, REGISTER, SYMBOL
from .audit_intel_inline_clone_worker import InlineCloneProbe, Row
from .audit_intel_inline_pipeline import MOV, RET
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import BUILDER, VTABLE, map_ranges


CONVERT_TAIL, CONVERT_SLOT = 0x3A23B0, 0x6D0
ORIGINAL_ADDRESS_NAME, STACK_NAME = 0x1EFFE98, 0x1F34240
NAMES, EXPR, SYMBOL_RECORD = INPUT + 0x1000, INPUT + 0x1400, INPUT + 0x1450
RANGES = {
    "clone_call_or_return": (0x366943, 0x3669BB),
    "convert_tail_transfer_to_call": (CONVERT_TAIL, 0x3A241E),
    "should_remove_inline_annotation": (0x368EE0, 0x369001),
    "remove_annotation_operand": OPERAND_RANGES["remove_annotation_operand"],
    "compare_annotation_names": ANNOTATION_RANGES["compare_string_bytes"],
}
DATA = ((ORIGINAL_ADDRESS_NAME, ORIGINAL_ADDRESS_NAME + 20), (STACK_NAME, STACK_NAME + 12))
KEEP_NAMED = (10, 11)
LOWERED_TAIL_OPCODES = {"JMP32m": "CALL64m", "JMP32r": "CALL64r", "JMP_4": "CALL64pcrel32"}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert struct.unpack("<Q", read_rva(image, VTABLE + CONVERT_SLOT, 8))[0] == image.OPTIONAL_HEADER.ImageBase + CONVERT_TAIL
    for site, address, name in ((0x368F9F, ORIGINAL_ADDRESS_NAME, b"NeedOriginalAddress"), (0x368FD1, STACK_NAME, b"InlineStack")):
        assert rip_target(instructions[site], 1) == address and image.get_string_at_rva(address) == name
    assert instructions[0x3669A2].op_str == "qword ptr [rax + 0x6d0]"
    for source, replacement in ((0x3A23D3, 0x454), (0x3A23EC, 0x455), (0x3A2405, 0x452)):
        assert instructions[source].operands[1].imm == replacement
    return dict(ranges=ranges, named_annotations=["NeedOriginalAddress", "InlineStack"], tail_lowering=LOWERED_TAIL_OPCODES,
                clone_worker="inline-clone-worker.json")


def install_native_tail_clone(probe, image):
    map_ranges(probe.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
    map_ranges(probe.machine, image, DATA, UC_PROT_READ, reuse_pages=True)
    probe.put(VTABLE + CONVERT_SLOT, "Q", CONVERT_TAIL)


class InlineTailCloneProbe(InlineCloneProbe):
    def __init__(self, image):
        super().__init__(image)
        install_native_tail_clone(self, image)
        self.put(BUILDER + 0x88, "QI", NAMES, 4)
        self.put(NAMES, "Q8x2Q", ORIGINAL_ADDRESS_NAME, 19, 20)
        self.put(NAMES + 32, "11s5x2Q", b"InlineStack", 11, 15)
        self.put(NAMES + 64, "5s11x2Q", b"Count", 5, 15)
        self.put(NAMES + 96, "5s11x2Q", b"Other", 5, 15)
        self.put(EXPR, "B7xQQ", 2, 0, SYMBOL_RECORD)


def operands_for_tail(opcode):
    if opcode == "JMP_4":
        return ((SYMBOL, EXPR),)
    if opcode == "JMP32m":
        return ((REGISTER, 0x33), (IMMEDIATE, 1), (REGISTER, 0), (IMMEDIATE, 16), (REGISTER, 0))
    return ((REGISTER, 0x33),)


def annotation(tag, value):
    signed_tag = tag if tag < 128 else tag - 256
    return IMMEDIATE, (signed_tag << 56) | value


def compare(image):
    probe = InlineTailCloneProbe(image)
    totals, witnesses = Counter(), []
    opcodes = (*LOWERED_TAIL_OPCODES, "JMP64r")
    series = ((), (12, 10, 13, 11), (10, 11, 255, 12), (12, 13, 8, 9), (10, 11))
    for opcode, tag, extras, tail_outer, spare in product(opcodes, (4, 5), series, (False, True), (0, 8)):
        prime = operands_for_tail(opcode)
        suffix = (MOV, RET) if not tail_outer else ()
        annotations = ((tag, 17), *((other, 30 + i) for i, other in enumerate(extras)))
        input_operands = (*prime, (MARKER, 0), *(annotation(*operand) for operand in annotations))
        row = Row(opcode, 0x661, input_operands)
        output, cursor, _, _ = probe.clone((MOV,), (row,), suffix, caller_count=19, entry_count=31,
                                            tail=tail_outer, spare=spare)
        final_opcode = opcode if tail_outer else LOWERED_TAIL_OPCODES.get(opcode, opcode)
        kept = tuple(operand for operand in annotations
                     if operand[0] in KEEP_NAMED or operand[0] == 4 and final_opcode == opcode)
        expected = Row(final_opcode, row.location, (*prime, (MARKER, 0), *(annotation(*operand) for operand in kept)))
        copied = copy_inline_instruction(Instruction(row.opcode, row.flags, row.location, row.operands),
                                         frozenset((*KEEP_NAMED, 4)), lower_tail=not tail_outer)
        assert (copied.opcode, copied.flags, copied.location, copied.operands) == (
            output[1].opcode, output[1].flags, output[1].location, output[1].operands)
        assert (output, cursor) == ((MOV, expected, *suffix), 2), (
            opcode, tag, extras, tail_outer, spare, output, cursor, expected,
        )
        totals.update(cases=1, tail_to_call_conversions=int(final_opcode != opcode),
                      retained_named=sum(item[0] in KEEP_NAMED for item in kept),
                      removed_annotations=len(annotations) - len(kept))
        if opcode == "JMP_4" and tag == 4 and extras == series[1] and spare == 0:
            witnesses.append(dict(tail_outer=tail_outer, transfer=final_opcode, tags=[item[0] for item in kept]))
    for extras, tail_outer in product(series, (False, True)):
        annotations = tuple((other, 30 + i) for i, other in enumerate(extras))
        row = MOV._replace(operands=(*MOV.operands, (MARKER, 0), *(annotation(*operand) for operand in annotations)))
        suffix = (RET,) if not tail_outer else ()
        output, cursor, _, _ = probe.clone((), (row, RET), suffix, caller_count=48, entry_count=91,
                                            tail=tail_outer, spare=0)
        kept = tuple(item for item in annotations if item[0] in KEEP_NAMED)
        expected = row._replace(operands=(*MOV.operands, (MARKER, 0), *(annotation(*item) for item in kept)))
        assert (output, cursor) == ((expected, RET), 2 if tail_outer else 1)
        totals.update(cases=1, retained_named=len(kept), removed_annotations=len(annotations) - len(kept))
    return dict(comparisons=dict(totals), tail_witnesses=witnesses)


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
    result = dict(sha256=digest, **observe(args.dll, image), **compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
