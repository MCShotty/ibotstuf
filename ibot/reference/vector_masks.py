"""Machine instructions selected by iBOT's x86 builders for vector plan masks."""

from collections.abc import Sequence
from typing import NamedTuple

from .x86_shortening import Instruction, prime_operand_count


class BranchComparison(NamedTuple):
    action: str
    selector: int | None


_LIFTED_PREDICATES = (0, 0, 36, 35, 32, 33, 37, 34, 0, 0, 0, 0, 40, 39, 41, 38)
_INTEGER_BRANCH_CONDITIONS = {predicate: condition for condition, predicate in enumerate(_LIFTED_PREDICATES) if predicate}


def integer_compare_opcode(opcode: int) -> bool:
    return 0x4E6 <= (opcode & 0xFFFFFFFF) <= 0x509


def prescan_marks_branch_or_compare(opcode: int, descriptor_flags: int, operands: Sequence[tuple[int, int]]) -> bool:
    """Apply the opcode-based exclusion before the vector planner visits a source block."""
    if integer_compare_opcode(opcode):
        return True
    if not descriptor_flags & (1 << 10):
        return False
    start = prime_operand_count(operands) + 1
    return all(((value >> 56) & 0xFF) not in (4, 5) for _, value in operands[start:])


def lifted_branch_predicate(condition: int) -> int:
    """Map the decoded 32-bit x86 condition to the selector stored by the planner."""
    condition &= 0xFFFFFFFF
    return _LIFTED_PREDICATES[condition] if condition < len(_LIFTED_PREDICATES) else 0


def branch_condition_for_integer_predicate(predicate: int) -> int:
    """Map a 32-bit VPlan integer predicate to the x86 conditional jump selector."""
    return _INTEGER_BRANCH_CONDITIONS.get(predicate & 0xFFFFFFFF, 0)


def prepare_branch_comparison(opcode: int, condition: int, type_kind: int) -> BranchComparison:
    """Choose the planner path. An insertion request also needs a supported builder width."""
    opcode &= 0xFFFFFFFF
    selector = lifted_branch_predicate(condition)
    float_compares = (0x52C, 0x52E, 0x4BB7, 0x4BB9, 0x4BBB, 0x4BBC, 0x4BBE)
    if integer_compare_opcode(opcode) or opcode in float_compares:
        return BranchComparison("reuse", selector)
    if selector == 32 and (type_kind & 0xFF) == 13:
        return BranchComparison("insert_zero_compare", selector)
    return BranchComparison("leave", None)


def integer_compare_immediate(width: int, register: int, immediate: int) -> Instruction | None:
    """Return the x86 register/immediate comparison the planner's builder appends."""
    immediate &= (1 << 64) - 1
    if 0xFFFFFFFF < immediate < 0xFFFFFFFF80000000:
        return None
    opcode = {32: "CMP32ri", 64: "CMP64ri32"}.get(width)
    if opcode is None:
        return None
    if immediate >= 1 << 63:
        immediate -= 1 << 64
    return Instruction(opcode, 0, 0, ((1, register & 0xFFFF), (2, immediate)))


def integer_compare_register_opcode(width: int) -> str | None:
    """Select the scalar register comparison for the resolved operand type width."""
    return {32: "CMP32rr", 64: "CMP64rr"}.get(width)


def compare_immediate(selector: int) -> int:
    """Return the VCMPPS immediate for an unsigned 64-bit lifted predicate."""
    return 4 if selector == 33 else 0


def packed_integer_compare(selector: int, vector_bits: int) -> str | None:
    """Choose the packed integer comparison for a lifted branch selector and vector width."""
    return "VPCMPEQDYrr" if (selector, vector_bits) == (32, 256) else None


def complement_mask(width, destination, source, temporary):
    """Lower plan opcode 70 with the scratch register supplied by its caller."""
    if width != 256:
        return ()
    return (("VPCMPEQDYrr", (temporary, temporary, temporary)),
            ("VXORPDYrr", (destination, source, temporary)))


def join_masks(width, destination, left, right):
    """Lower plan opcode 29 on two vector register operands."""
    if width != 256:
        return ()
    return (("VORPDYrr", (destination, left, right)),)
