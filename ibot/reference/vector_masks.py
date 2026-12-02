"""Machine instructions selected by iBOT's x86 builders for vector plan masks."""


def lifted_branch_predicate(condition: int) -> int:
    """Map the decoded 32-bit x86 condition to the selector stored by the planner."""
    condition &= 0xFFFFFFFF
    selectors = (0, 0, 36, 35, 32, 33, 37, 34, 0, 0, 0, 0, 40, 39, 41, 38)
    return selectors[condition] if condition < len(selectors) else 0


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
