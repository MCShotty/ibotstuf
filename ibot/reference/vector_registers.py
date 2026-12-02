"""Allocate the x64 vectorizer's temporary register operands in module order."""

from dataclasses import dataclass


def vector_memory_opcode(width: int, load: int) -> str | None:
    """Select the x86 register-memory move from the builder's 32-bit width and byte flag."""
    width &= 0xFFFFFFFF
    if width == 256:
        return "VMOVDQUYrm" if load & 0xFF else "VMOVDQUYmr"
    if width == 64:
        return "VMOVQI2PQIrm" if load & 0xFF else "VMOVPDI2DImr"
    return None


@dataclass
class X86VectorRegisterAllocator:
    next_ordinal: int = 0

    def allocate(self, type_kind: int) -> int:
        """Return the 16-bit operand ID for an eight-bit compiler type kind."""
        register = 400 + 4 * self.next_ordinal
        self.next_ordinal = (self.next_ordinal + 1) & 0xFFFFFFFFFFFFFFFF
        if type_kind != 0x0D:
            register |= 1
        return register & 0xFFFF
