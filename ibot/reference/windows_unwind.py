"""Emit AMD64 unwind records for translated PE code and remap version-one prologues."""

from collections.abc import Mapping
import struct
from typing import NamedTuple

from .x86_relaxation import x86_nop_padding


class PlainUnwindImage(NamedTuple):
    payload: bytes
    word_offsets: tuple[int, ...]
    metadata_ranges: tuple[tuple[int, int, int, int], ...]


class HandlerTrampoline(NamedTuple):
    payload: bytes
    entry_offset: int
    pointer_offset: int
    jump_relocation: tuple[int, ...]
    pointer_relocation: tuple[int, ...]


def append_gs_handler_trampoline(code: bytes, source_handler_rva: int) -> HandlerTrampoline:
    """Append the first-use AMD64 GS jump and pointer slot and form their two writer relocations."""
    if not 0 <= source_handler_rva <= 0xffffffff:
        raise ValueError("The source handler RVA must fit in a 32-bit image offset")
    entry = len(code)
    jump = bytes.fromhex("ff2500000000")
    gap = -(entry + len(jump)) % 8
    pointer = entry + len(jump) + gap
    if pointer > 0xffffffff:
        raise ValueError("The translated pointer location exceeds the writer's 32-bit offsets")
    payload = code + jump + x86_nop_padding(gap, 2, 0) + bytes(8)
    return HandlerTrampoline(payload, entry, pointer, (1, 1, 1, pointer, entry, entry + 2, 4),
                             (0, 0, 1, source_handler_rva, pointer, pointer, 0))


def append_plain_unwind(code: bytes, extents: Mapping[int, tuple[int, int]],
                        headers: Mapping[int, bytes]) -> PlainUnwindImage:
    """Append single-fragment AMD64 plain unwind records in writer order, keyed by source function."""
    return append_fragment_unwind(code, {f: (hot, None) for f, hot in extents.items()}, headers, {})


def append_fragment_unwind(code: bytes, extents: Mapping[int, tuple[tuple[int, int], tuple[int, int] | None]],
                           headers: Mapping[int, bytes], gs_handler_words: Mapping[int, int], *,
                           enabled: bool = True) -> PlainUnwindImage:
    """Append Intel's plain and GS-only records, including cold ranges chained to the hot entry.

    Bounds and reference positions use section offsets. A resolved GS handler word can wrap
    modulo 2**32 when its symbol precedes the translated section.
    """
    if not enabled:
        return PlainUnwindImage(bytes(code), (), ((0, 0, 0, 0),) * len(extents))
    payload = bytearray(code)
    payload.extend(bytes(-len(code) % 4))
    words, ranges = [], []
    for function, (hot, cold) in extents.items():
        spans = (hot,) if cold is None else (hot, cold)
        if any(not 0 <= begin < end <= len(code) for begin, end in spans):
            raise ValueError("Function extent lies outside the translated code")
        record = headers.get(function)
        if record is None:
            ranges.append((0, 0, 0, 0))
            continue
        if len(record) < 4:
            raise ValueError("Truncated AMD64 unwind header")
        header_size = 4 + 2 * ((record[2] + 1) & ~1)
        gs = function in gs_handler_words
        if gs:
            if record[0] not in (9, 17, 25) or len(record) != header_size + 16:
                raise ValueError("Expected a GS handler and three language words after the unwind codes")
        elif record[0] not in (1, 2) or len(record) != header_size:
            raise ValueError("Expected a complete version-one or version-two AMD64 unwind record without a handler")
        origin = len(payload)
        if cold is not None:
            payload.extend(struct.pack("<4I", *cold, origin + 12, 0x21 | record[3] << 24))
            words.extend((origin, origin + 4, origin + 8))
        start = len(payload)
        payload.extend(struct.pack("<3I", *hot, start + 12))
        words.extend((start, start + 4, start + 8))
        payload.extend(record[:header_size])
        if gs:
            words.append(len(payload))
            payload.extend(struct.pack("<I", gs_handler_words[function] & 0xffffffff))
            payload.extend(record[header_size + 4:])
        ranges.append((start, len(payload), origin, start))
    return PlainUnwindImage(bytes(payload), tuple(words), tuple(ranges))


class UnwindCode(NamedTuple):
    slot: int
    offset: int
    opcode: int
    info: int
    operand: int


def unwind_codes(record: bytes) -> tuple[UnwindCode, ...]:
    """Decode the variable-width operations in an AMD64 version-one unwind header."""
    if len(record) < 4 or record[0] & 7 != 1:
        raise ValueError("Expected a version-one AMD64 unwind record")
    size, count = record[1:3]
    if len(record) < 4 + 2 * ((count + 1) & ~1):
        raise ValueError("Truncated unwind-code array")
    codes = []
    slot = 0
    while slot < count:
        i = 4 + 2 * slot
        offset, code = record[i:i + 2]
        op, info = code & 15, code >> 4
        if offset > size:
            raise ValueError("Unwind operation is outside the prologue")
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
        operand = int.from_bytes(record[i + 2:i + 2 * used], "little")
        codes.append(UnwindCode(slot, offset, op, info, operand))
        slot += used
    return tuple(codes)


def remap_prologue_offsets(record: bytes, boundaries: Mapping[int, int]) -> bytes:
    """Map source instruction ends to output ends. Preserve operand slots, padding and trailing handler data."""
    codes = unwind_codes(record)
    size = record[1]
    if boundaries.get(0) != 0 or size not in boundaries:
        raise ValueError("Missing entry or end of prologue")
    ordered = sorted((src, dst) for src, dst in boundaries.items() if 0 <= src <= size)
    if any(dst < 0 or dst > 255 for _, dst in ordered) or any(a[1] > b[1] for a, b in zip(ordered, ordered[1:])):
        raise ValueError("Prologue positions must fit one byte and follow output order")
    out = bytearray(record)
    out[1] = boundaries[size]
    for code in codes:
        if code.offset not in boundaries:
            raise ValueError("Unwind operation does not end at a mapped prologue boundary")
        out[4 + 2 * code.slot] = boundaries[code.offset]
    return bytes(out)
