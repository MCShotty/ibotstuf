"""Replay Intel's immediate address guards and paired method targets."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ

from ibot.reference.promotion import immediate_promotion_operands
from .audit_intel_icp_index_vector import (
    DESTINATIONS, FETCH_LOAD, IMMEDIATE, LOCATION, MARKER, OPERANDS, REGISTER, SOURCE, SOURCE_COPY, SYMBOL,
)
from .audit_intel_icp_target_vector import R10, R11, TAIL_CALL, TargetVectorProbe, check_transfers
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva
from .audit_intel_x86_shortening import map_ranges


CONSTANT_EXPRESSION = (0x2B8E60, 0x2B8F48)
ADDITIONAL_HELPERS = {
    "binary_expression": (0x2BC170, 0x2BC24E),
    "free_rejected_blocks": (0x2EF630, 0x2EF683),
}
RANGES = {
    "sequence_selection": (0x3B078E, 0x3B07B1),
    "guard_operands": (0x3B0E8F, 0x3B10A7),
    "promoted_transfer": (0x3B1451, 0x3B1515),
    "reject_result": (0x3B163E, 0x3B1697),
    "constant_expression": CONSTANT_EXPRESSION,
    **ADDITIONAL_HELPERS,
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x3B0794, "je", "0x3b0e8f"),
        (0x3B07A2, "jne", "0x3b0e8f"),
        (0x3B0EC9, "call", "qword ptr [rax + 0x50]"),
        (0x3B0F90, "movsxd", "rax, ecx"),
        (0x3B0F96, "jne", "0x3b163e"),
        (0x3B1025, "call", "0x2b8f50"),
        (0x3B103E, "call", "0x2b8e60"),
        (0x3B1053, "call", "0x2bc170"),
        (0x3B168A, "call", "0x2ef630"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return ranges


class ImmediateGuardProbe(TargetVectorProbe):
    def __init__(self, image):
        super().__init__(image)
        start, stop = CONSTANT_EXPRESSION
        self.machine.mem_write(start, read_rva(image, start, stop - start))
        map_ranges(self.machine, image, ADDITIONAL_HELPERS.values(), UC_PROT_READ | UC_PROT_EXEC)

    def check_comparison_operand(self, operand, symbol, offset):
        if not symbol:
            assert operand == (IMMEDIATE, offset)
            return
        if not offset:
            assert self.symbol_value(operand) == symbol
            return
        kind, address = operand
        assert kind == SYMBOL
        expression_kind, tag, location, left, right = self.get(address, "B3xIQQQ")
        assert (expression_kind, tag & 0xFFFFFF, location) == (0, 0, 0)
        assert self.symbol_value((SYMBOL, left)) == symbol
        constant_kind, _, constant_location, value = self.get(right, "B3xIQq")
        assert (constant_kind, constant_location, value) == (1, 0, offset)


def compare(probe):
    sources = (
        (0x455, 0x7A7, ((REGISTER, R10),)),
        (0x452, 0x7A4, ((REGISTER, R10), (IMMEDIATE, 8), (REGISTER, R11), (IMMEDIATE, -96), (REGISTER, 0))),
    )
    symbol = DESTINATIONS
    ordinary = (
        ((0, -(1 << 31)), (0, -1), (0, (1 << 31) - 1)),
        ((symbol, 1 << 36), (0, 0), (symbol, -(1 << 34))),
        ((0, -128), (0, 127)),
    )
    method_pairs = (
        (((0, 1 << 34), (symbol, 1 << 36)),
         ((symbol + 0x40, -4096), (symbol + 0x80, 1234))),
        (((symbol, 1 << 35), (0, -(1 << 35)), (symbol + 0x40, 0)),
         ((symbol + 0x40, 0), (symbol + 0x80, 1 << 32), (symbol + 0xC0, -(1 << 32)))),
    )
    target_modes = (
        *((targets, (), False) for targets in ordinary),
        *((targets, methods, old) for (targets, methods), old in product(method_pairs, (False, True))),
    )
    fetch_patterns = ((), (SOURCE, FETCH_LOAD, SOURCE_COPY, SOURCE))
    probe.put_instruction(FETCH_LOAD, OPERANDS + 0x100, 0x9EE, 1, LOCATION + 1,
                          ((REGISTER, R11), (IMMEDIATE, 0x12340000)))
    counts = dict(immediate_guards=0, paired_method_guards=0, out_of_range=0)
    examples = {}
    cases = product(sources, target_modes, fetch_patterns, (False, True), (False, True))
    for (call, jump, operands), (targets, methods, old), fetch, tail, relative in cases:
        source_operands = operands + (((MARKER, 0), (IMMEDIATE, TAIL_CALL)) if tail else ())
        for inst, data in ((SOURCE, OPERANDS), (SOURCE_COPY, OPERANDS + 0x200)):
            probe.put_instruction(inst, data, jump if tail else call, 0, LOCATION, source_operands)
        expected = immediate_promotion_operands(targets, methods)
        assert expected is not None
        blocks = probe.run_targets(targets, fetch, relative, old_sequence=old, method_targets=methods)
        opcodes = check_transfers(probe, blocks, targets, fetch, tail=tail)
        assert not probe.annotation_values
        opcode = "CMP64ri32" if len(operands) == 1 else "CMP64mi32"
        for index, (comparison_symbol, offset) in enumerate(expected):
            comparison, _ = blocks[index * 2][1]
            assert comparison[:3] == (opcode, 0, LOCATION)
            assert comparison[3][:-1] == operands
            probe.check_comparison_operand(comparison[3][-1], comparison_symbol, offset)
        counts["paired_method_guards" if methods else "immediate_guards"] += 1
        if old and len(operands) == 5 and (targets, methods) == method_pairs[0] and not fetch and not relative:
            examples["tail" if tail else "call"] = dict(
                guard_addends=[offset for _, offset in expected],
                numeric_transfer=targets[0][1], blocks=opcodes,
            )

    out_of_range = (-(1 << 31) - 1, 1 << 31, (1 << 32) - 1, 1 << 32)
    for (call, jump, operands), tail, position, invalid in product(sources, (False, True), range(3), out_of_range):
        source_operands = operands + (((MARKER, 0), (IMMEDIATE, TAIL_CALL)) if tail else ())
        probe.put_instruction(SOURCE, OPERANDS, jump if tail else call, 0, LOCATION, source_operands)
        targets = [(0, -1), (symbol, 1 << 36), (0, 42)]
        targets[position] = (0, invalid)
        assert immediate_promotion_operands(targets) is None
        assert probe.run_targets(targets, (), False, old_sequence=False) == ()
        assert len(probe.labels) == position * 2 + int(position > 0 and not tail)
        assert not probe.annotation_values
        counts["out_of_range"] += 1
    assert examples.keys() == {"call", "tail"}
    return dict(cases=counts, paired_method_examples=examples)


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), comparison=compare(ImmediateGuardProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
