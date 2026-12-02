"""Machine instructions selected by iBOT's x86 builders for vector plan masks."""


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
