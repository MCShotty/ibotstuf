"""Adjust version-one AMD64 unwind offsets using measured instruction boundaries."""

from collections.abc import Mapping


def remap_prologue_offsets(record: bytes, boundaries: Mapping[int, int]) -> bytes:
    """Map source instruction ends to output ends. Preserve operand slots, padding and trailing handler data."""
    if len(record) < 4 or record[0] & 7 != 1:
        raise ValueError("Expected a version-one AMD64 unwind record")
    size, count = record[1:3]
    if len(record) < 4 + 2 * ((count + 1) & ~1):
        raise ValueError("Truncated unwind-code array")
    if boundaries.get(0) != 0 or size not in boundaries:
        raise ValueError("Missing entry or end of prologue")
    ordered = sorted((src, dst) for src, dst in boundaries.items() if 0 <= src <= size)
    if any(dst < 0 or dst > 255 for _, dst in ordered) or any(a[1] > b[1] for a, b in zip(ordered, ordered[1:])):
        raise ValueError("Prologue positions must fit one byte and follow output order")
    out = bytearray(record)
    out[1] = boundaries[size]
    slot = 0
    while slot < count:
        i = 4 + 2 * slot
        offset, code = record[i:i + 2]
        op, info = code & 15, code >> 4
        if offset > size or offset not in boundaries:
            raise ValueError("Unwind operation does not end at a mapped prologue boundary")
        if op == 1 and info in (0, 1):
            used = 2 + info
        elif op in (4, 8):
            used = 2
        elif op in (5, 9):
            used = 3
        elif op in (0, 2, 3, 10):
            used = 1
        else:
            raise ValueError(f"Unsupported AMD64 unwind opcode {op} with info {info}")
        if slot + used > count:
            raise ValueError("Truncated unwind operation operands")
        out[i] = boundaries[offset]
        slot += used
    return bytes(out)
