"""Locate a RIP-relative displacement in decoded LLVM operands and encoded x86-64 instructions."""

from .decoded_call_promotion import REGISTER, RIP
from .x86_shortening import IMMEDIATE, prime_operand_count


def rip_displacement_operand(operands):
    operands = operands[:prime_operand_count(operands)]
    for i in range(len(operands) - 4):
        if (operands[i:i + 3] == ((REGISTER, RIP), (IMMEDIATE, 1), (REGISTER, 0))
                and operands[i + 4][0] == REGISTER):
            return i + 3
    return None


_PREFIXES = {0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3, *range(0x40, 0x50)}


def rip_displacement_field(encoded: bytes) -> int:
    """Return the disp32 offset in an instruction already decoded as RIP-relative."""
    i = 0
    while i < len(encoded) and encoded[i] in _PREFIXES:
        i += 1
    if i + 1 >= len(encoded):
        raise ValueError("Missing opcode or ModR/M in a RIP-relative instruction")
    opcode, second = encoded[i:i + 2]
    if opcode == 0x0F:
        modrm = i + 2 + (second in (0x38, 0x3A))
    elif opcode == 0x62:
        modrm = i + 5  # EVEX prefix and opcode
    elif opcode == 0xC4 or (opcode == 0x8F and (second & 0x1F) >= 8):
        modrm = i + 4  # three-byte VEX or XOP prefix and opcode
    elif opcode in (0xC5, 0xD5):
        modrm = i + 3  # two-byte VEX or REX2 prefix and opcode
    else:
        modrm = i + 1
    if modrm + 5 > len(encoded) or encoded[modrm] & 0xC7 != 5:
        raise ValueError("Expected mod=00 and r/m=101 followed by a four-byte displacement")
    return modrm + 1
