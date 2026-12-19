"""Reconstruct the register operands of decoded and generated x86 instructions during vector lifting."""

import subprocess
from collections.abc import Sequence
from typing import NamedTuple

from .guarded_block_layout import SYMBOL
from .vector_register_interference import VIRTUAL_BASE
from .x86_shortening import IMMEDIATE, prime_operand_count


REGISTER = 1
IMMEDIATE_INDEX = (1 << 64) - 1
EXPRESSION_INDEX = IMMEDIATE_INDEX - 1


class OperandDescriptor(NamedTuple):
    explicit_definitions: int
    implicit_reads: tuple[int, ...]
    implicit_definitions: tuple[int, ...]


class LiftedOperands(NamedTuple):
    raw_definition: int
    primary: int
    additional: tuple[int, ...]
    indices: tuple[int, ...]

    @property
    def reads(self):
        return tuple(r for r in self.indices if r not in (IMMEDIATE_INDEX, EXPRESSION_INDEX))


def llvm_lift_tables(tool):
    """Read register roots and instruction descriptors from the upstream LLVM MC bridge."""
    roots, descriptors = [0], {}
    for line in subprocess.check_output([tool, "--lift-tables"], text=True).splitlines():
        kind, name, *fields = line.split()
        if kind == "r":
            if int(name) != len(roots):
                raise ValueError(f"Unexpected register number {name}")
            roots.append(int(fields[0]))
        elif kind == "i":
            definitions, reads, *registers = map(int, fields)
            descriptors[name] = OperandDescriptor(definitions, tuple(registers[:reads]), tuple(registers[reads:]))
        else:
            raise ValueError(f"Unknown LLVM table record {kind}")
    return tuple(roots), descriptors


def lift_operands(operands: Sequence[tuple[int, int]], descriptor: OperandDescriptor, roots: Sequence[int]) -> LiftedOperands:
    """Build the ordered register, immediate and expression indices for an ordinary x86 MC instruction."""
    def root(register):
        return register if register >= VIRTUAL_BASE else roots[register]

    operands = operands[:prime_operand_count(operands)]
    raw = next((v for k, v in operands[:descriptor.explicit_definitions] if k == REGISTER), 0)
    indices = []
    # Intel gives only the first explicit destination its own definition, even for XCHG.
    for kind, value in operands[int(bool(raw)):]:
        if kind == REGISTER:
            if value:
                indices.append(root(value))
        elif kind == IMMEDIATE:
            indices.append(IMMEDIATE_INDEX)
        elif kind == SYMBOL:
            indices.append(EXPRESSION_INDEX)
        else:
            raise ValueError(f"Unsupported x86 lift operand kind {kind}")
    indices.extend(root(reg) for reg in descriptor.implicit_reads)
    additional = tuple(sorted({root(reg) for reg in descriptor.implicit_definitions}))
    return LiftedOperands(raw, root(raw), additional, tuple(indices))
