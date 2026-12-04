"""Compute the default Intel x86 live-in masks used to choose branch-conversion temporaries."""

from functools import cache
from typing import NamedTuple

from .false_dependencies import is_zeroing_gpr_xor
from .inline_module import is_tail_call
from .liveness import refine_live_registers, solve_liveness
from .mispredict import TEMPORARY_GPR_CANDIDATES
from .x86_shortening import prime_operand_count


EFLAGS, RSP, SSP = 28, 61, 69
RETURN_REGISTERS = (51, 56, 54, 135, 136)  # RAX, RDX, RCX, XMM0, XMM1
ARGUMENT_REGISTERS = (60, 55, 56, 54, 119, 120)  # RSI, RDI, RDX, RCX, R8, R9
FULL_WIDTH_GPRS = TEMPORARY_GPR_CANDIDATES | {RSP}


class DecodedLiveness(NamedTuple):
    before: dict[int, tuple[frozenset[int], ...]]
    live_out: dict[int, frozenset[int]]


def register_transfer(row, descriptor, aliases, subregisters):
    """Return the killed and generated registers with the default assume-ABI option clear."""
    operands = row.operands[:prime_operand_count(row.operands)]
    tail = is_tail_call(row)
    if tail or row.opcode.startswith("CALL"):
        returns = frozenset().union(*(aliases[r] for r in RETURN_REGISTERS))
        reads = {r for kind, r in operands if kind == 1} | set(ARGUMENT_REGISTERS)
        if not tail:
            reads.update((RSP, SSP))
        if tail and EFLAGS in descriptor.implicit_reads:
            reads.add(EFLAGS)
        return returns, returns.union(*(aliases[r] for r in reads))

    definitions = set(descriptor.implicit_definitions)
    definitions.update(r for kind, r in operands[:descriptor.explicit_definitions] if kind == 1)
    killed = frozenset().union(*(subregisters[r] for r in definitions))
    if row.opcode == "CFI_INSTRUCTION" or is_zeroing_gpr_xor(row):
        return killed, frozenset()
    reads = set(descriptor.implicit_reads)
    reads.update(r for kind, r in operands[descriptor.explicit_definitions:] if kind == 1)
    return killed, frozenset().union(*(aliases[r] for r in reads))


def decoded_live_registers(function, descriptors, aliases, subregisters):
    """Compute the refined instruction live-in and block live-out masks."""
    labels = {block.label: i for i, block in enumerate(function.blocks)}
    children = tuple(members - {r} for r, members in enumerate(subregisters))
    count = len(aliases)

    @cache
    def transfer(row):
        return register_transfer(row, descriptors[row.opcode], aliases, subregisters)

    @cache
    def refine(live):
        return refine_live_registers(live, count, FULL_WIDTH_GPRS, children, aliases)

    blocks = [(tuple(transfer(row) for row in block.code), tuple(labels[edge.target] for edge in block.successors))
              for block in function.blocks]
    outputs, before = solve_liveness(blocks, set(range(count)) - {EFLAGS})
    return DecodedLiveness(
        {b.label: tuple(refine(frozenset(mask)) for mask in masks)
         for b, masks in zip(function.blocks, before, strict=True)},
        {b.label: refine(frozenset(mask)) for b, mask in zip(function.blocks, outputs, strict=True)},
    )
