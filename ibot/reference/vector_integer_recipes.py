"""Emit the producer of an eight-lane i32 arithmetic branch mask in iBOT's vector plan."""

from typing import NamedTuple

from .vector_immediates import REGISTER, immediate_broadcast, keeps_vector_immediate
from .vector_masks import lifted_branch_predicate, packed_integer_compare
from .vector_opcodes import lookup_packed_opcode
from .vector_registers import X86VectorRegisterAllocator
from .x86_shortening import IMMEDIATE, Instruction


class IntegerMaskEmission(NamedTuple):
    instructions: tuple[Instruction, ...]
    mask_register: int


# Integer and floating-point types select the two classes in the x86 temporary allocator.
INT_KIND, FLOAT_KIND = 13, 2


def _operation(
    rows: list[Instruction], registers: X86VectorRegisterAllocator, scalar_opcode: str,
    packed_opcode: str, source: int, immediate: int,
) -> int:
    if keeps_vector_immediate(scalar_opcode):
        operand = (IMMEDIATE, immediate)
    else:
        vector = registers.allocate(FLOAT_KIND)
        integer = registers.allocate(INT_KIND)
        rows.extend(immediate_broadcast(32, 256, vector, vector, integer, immediate))
        operand = (REGISTER, vector)
    destination = registers.allocate(FLOAT_KIND)
    rows.append(Instruction(packed_opcode, 0, 0, ((REGISTER, destination), (REGISTER, source), operand)))
    return destination


def emit_i32_arithmetic_mask(
    opcode: str, immediate: int, condition: int, source_register: int, registers: X86VectorRegisterAllocator,
    *, copy_from_vector: bool = False,
) -> IntegerMaskEmission:
    """Lower an admitted register/immediate producer and its prepared JE or JNE.

    The source is the register ID resolved by the plan. A preceding scalar
    VMOVD from XMM to integer supplies a packed register copy at this boundary.
    The allocator is shared with the other recipes in the module.
    """
    if opcode not in ("ADD32ri8", "AND32ri", "SHL32ri", "SHR32ri") or condition not in (4, 5):
        raise NotImplementedError(f"Unmodeled i32 arithmetic branch {opcode}, condition {condition}")
    source = source_register & 0xFFFF
    rows = []
    if copy_from_vector:
        moved = registers.allocate(FLOAT_KIND)
        move = lookup_packed_opcode("VMOVPDI2DIrr", 32, 256)
        assert move is not None
        rows.append(Instruction(move, 0, 0, ((REGISTER, moved), (REGISTER, source))))
        source = moved
    packed = lookup_packed_opcode(opcode, 32, 256)
    assert packed is not None
    mask = _operation(rows, registers, opcode, packed, source, immediate)
    compare = packed_integer_compare(lifted_branch_predicate(condition), 256)
    if compare is not None:
        mask = _operation(rows, registers, "CMP32ri", compare, mask, 0)
    return IntegerMaskEmission(tuple(rows), mask)
