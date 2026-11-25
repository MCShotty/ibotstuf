"""Displacement and opcode rules for the verified Intel x86 branch forms."""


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
