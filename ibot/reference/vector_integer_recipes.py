"""Emit packed i32 operations and their branch masks in iBOT's vector plan."""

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


def has_packed_accumulator_result(opcode: str) -> bool:
    """Recognize the widening worker's implicit EAX destination when the MC row has no explicit one."""
    return opcode in ("ADD32i32", "AND32i32", "OR32i32")


def emit_i32_immediate_operation(
    rows: list[Instruction], registers: X86VectorRegisterAllocator, scalar_opcode: str,
    packed_opcode: str, source: int, immediate: int, *, setup: list[Instruction] | None = None,
    constants: dict[int, int] | None = None,
) -> int:
    """Emit the packed operation and reuse materialized immediates from the supplied constant table."""
    if keeps_vector_immediate(scalar_opcode):
        operand = (IMMEDIATE, immediate)
    else:
        cached = {} if constants is None else constants
        if immediate not in cached:
            vector = registers.allocate(FLOAT_KIND)
            integer = registers.allocate(INT_KIND)
            target = rows if setup is None else setup
            target.extend(immediate_broadcast(32, 256, vector, vector, integer, immediate))
            cached[immediate] = vector
        operand = (REGISTER, cached[immediate])
    destination = registers.allocate(FLOAT_KIND)
    source_operand = (REGISTER, source)
    inputs = (operand, source_operand) if has_packed_accumulator_result(scalar_opcode) else (source_operand, operand)
    rows.append(Instruction(packed_opcode, 0, 0, ((REGISTER, destination), *inputs)))
    return destination


def emit_i32_arithmetic_mask(
    opcode: str, immediate: int, condition: int, source_register: int, registers: X86VectorRegisterAllocator,
    *, copy_from_vector: bool = False,
) -> IntegerMaskEmission:
    """Lower an admitted register/immediate producer and its scalar branch.

    The source is the register ID resolved by the plan. A preceding scalar
    VMOVD from XMM to integer supplies a packed register copy at this boundary.
    The allocator is shared with the other recipes in the module.
    For explicit destinations only JE adds a comparison with zero. The
    other fifteen conditions use the arithmetic vector as their edge mask.
    The implicit EAX forms cover the JNE mask with a resolved accumulator input.
    """
    explicit = opcode in ("ADD32ri8", "AND32ri", "SHL32ri", "SHR32ri")
    accumulator = has_packed_accumulator_result(opcode) and condition == 5
    if not (explicit or accumulator) or not 0 <= condition < 16:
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
    mask = emit_i32_immediate_operation(rows, registers, opcode, packed, source, immediate)
    compare = packed_integer_compare(lifted_branch_predicate(condition), 256)
    if compare is not None:
        mask = emit_i32_immediate_operation(rows, registers, "CMP32ri", compare, mask, 0)
    return IntegerMaskEmission(tuple(rows), mask)
