"""Opcode rules for the Intel AngelFire forward vectorizer."""

from collections.abc import Set


SIGNATURE_OPCODES = (
    0x301B, 0x2F28, 0x2D9F, 0x2115, 0x4BA0, 0x2089, 0x301D,
    0x2D9E, 0x454, 0x1416, 0x1E2C, 0x1C7B, 0x9FC,
)
PACKED_OPCODES = frozenset({
    0x13CD, 0x18B0, 0x1C7B, 0x1DE3, 0x203D, 0x20CB, 0x2E8B, 0x2FD3, 0x2FD4, 0x4B57,
})
WIDTH_SENSITIVE_STORE = 0x2EC4


def matches_loop_opcode_signature(opcodes: Set[int]) -> bool:
    return all(opcode in opcodes or opcode - 1 in opcodes for opcode in SIGNATURE_OPCODES)


def classify_packed_opcode(opcode: int, width: int) -> int:
    if opcode in PACKED_OPCODES:
        return 0
    if opcode == WIDTH_SENSITIVE_STORE and width == 8:
        return 1
    return -1
