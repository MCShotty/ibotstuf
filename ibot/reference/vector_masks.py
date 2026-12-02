"""Machine instructions selected by iBOT's x86 builders for vector plan masks."""

from typing import NamedTuple

from .x86_shortening import Instruction


class BranchComparison(NamedTuple):
    action: str
    selector: int | None


def lifted_branch_predicate(condition: int) -> int:
    """Map the decoded 32-bit x86 condition to the selector stored by the planner."""
    condition &= 0xFFFFFFFF
    selectors = (0, 0, 36, 35, 32, 33, 37, 34, 0, 0, 0, 0, 40, 39, 41, 38)
    return selectors[condition] if condition < len(selectors) else 0


def prepare_branch_comparison(opcode: int, condition: int, type_kind: int) -> BranchComparison:
    """Choose the planner path. An insertion request also needs a supported builder width."""
    opcode &= 0xFFFFFFFF
    selector = lifted_branch_predicate(condition)
    # The contiguous range is the x86 integer CMP family in the pinned build.
    float_compares = (0x52C, 0x52E, 0x4BB7, 0x4BB9, 0x4BBB, 0x4BBC, 0x4BBE)
    if 0x4E6 <= opcode <= 0x509 or opcode in float_compares:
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


def compare_immediate(selector: int) -> int:
    """Return the VCMPPS immediate for an unsigned 64-bit lifted predicate."""
    return 4 if selector == 33 else 0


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
