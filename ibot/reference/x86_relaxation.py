"""Displacement, branch encoding, and padding rules for Intel's x86 output."""


BRANCH_WIDENINGS = {
    "JCC_1": ("JCC_2", "JCC_4"),
    "JMP_1": ("JMP_2", "JMP_4"),
}


def fixup_needs_relaxation(displacement: int, resolved: bool) -> bool:
    return not resolved or not -128 <= displacement <= 127


def widened_branch(opcode: str, *, mode_bits: int) -> str:
    word, doubleword = BRANCH_WIDENINGS[opcode]
    return word if mode_bits == 16 else doubleword


def pc_relative_displacement(target: int, field_address: int, field_width: int) -> int:
    return target - field_address - field_width


def layout_uses_short_branch(block_start: int, block_size: int, target: int) -> bool:
    if target > block_start:
        return target - block_start <= 127
    return block_start + block_size - target <= 128


_NOP_BYTES = tuple(bytes.fromhex(code) for code in (
    "", "90", "6690", "0f1f00", "0f1f4000", "0f1f440000", "660f1f440000", "0f1f8000000000",
    "0f1f840000000000", "660f1f840000000000", "662e0f1f840000000000",
))
_NOP_BYTES_16BIT = (b"", b"\x90", b"\x66\x90", b"\x8d\x74\x00", b"\x8d\xb4\x00\x00")


def x86_nop_padding(length: int, features: int, tuning: int) -> bytes:
    """Encode padding using the maximum NOP width selected by the native feature words."""
    if features & (1 << 63):
        maximum, table = 4, _NOP_BYTES_16BIT
    else:
        table = _NOP_BYTES
        if not (features | tuning) & 2:
            maximum = 1
        elif tuning & 0x40:
            maximum = 7
        elif tuning & 0x100:
            maximum = 15
        else:
            maximum = 10 + int(bool(tuning & 0x80))

    def encode(size: int) -> bytes:
        base = min(size, 10)
        return b"\x66" * (size - base) + table[base]

    full, tail = divmod(length, maximum)
    return encode(maximum) * full + encode(tail)
