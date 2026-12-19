"""Temporary registers, broadcasts and memory moves in Intel's x86 vectorizer."""

from dataclasses import dataclass

from .vector_register_interference import VIRTUAL_BASE


def register_alias_for_bits(register, bits, aliases, widths):
    """Select the first numbered overlapping register of the requested byte width."""
    register &= 0xFFFF
    if register >= VIRTUAL_BASE:
        return register
    width = (bits & 0xFFFF_FFFF_FFFF_FFFF) >> 3
    return min((r for r in aliases[register] if widths[r] == width), default=register)


def register_broadcast(element_bits: int, target_bits: int, destination: int, source: int):
    """Return the register-to-register broadcast selected by the x86 vectorizer."""
    if element_bits != 32 or (target_bits & 0xFFFFFFFF) != 256:
        return ()
    return (("VBROADCASTSSYrr", (destination & 0xFFFF, source & 0xFFFF)),)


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
        register = VIRTUAL_BASE + 4 * self.next_ordinal
        self.next_ordinal = (self.next_ordinal + 1) & 0xFFFFFFFFFFFFFFFF
        if type_kind != 0x0D:
            register |= 1
        return register & 0xFFFF
