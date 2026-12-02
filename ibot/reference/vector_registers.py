"""Allocate the x64 vectorizer's temporary register operands in module order."""

from dataclasses import dataclass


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
