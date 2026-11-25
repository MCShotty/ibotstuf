"""Read relocation data from Intel's translation metadata FlatBuffer."""

from collections import defaultdict
from collections.abc import Collection, Iterable
import struct
from typing import NamedTuple


class RelocationMetadata(NamedTuple):
    earlier_tables: tuple[int | None, int | None]
    layout: tuple[tuple[int, ...], ...]
    trampolines: tuple[tuple[int, ...], ...]
    remaining: tuple[tuple[int, ...], ...]
    words: tuple[int, ...]


def _fields(data: bytes, table: int, widths: tuple[int, ...]) -> tuple[int | None, ...]:
    if not 4 <= table <= len(data) - 4:
        raise ValueError("FlatBuffer table is outside the metadata buffer")
    vtable = table - struct.unpack_from("<i", data, table)[0]
    if not 4 <= vtable <= len(data) - 4:
        raise ValueError("FlatBuffer vtable is outside the metadata buffer")
    vtable_size, table_size = struct.unpack_from("<2H", data, vtable)
    if not 4 <= vtable_size <= len(data) - vtable or vtable_size % 2 or not 4 <= table_size <= len(data) - table:
        raise ValueError("Invalid FlatBuffer table size")
    fields = []
    for index, width in enumerate(widths):
        slot = 4 + 2 * index
        offset = struct.unpack_from("<H", data, vtable + slot)[0] if slot < vtable_size else 0
        if offset and not 4 <= offset <= table_size - width:
            raise ValueError("FlatBuffer field is outside its table")
        fields.append(table + offset if offset else None)
    return tuple(fields)


def _target(data: bytes, field: int | None) -> int | None:
    if field is None:
        return None
    offset, = struct.unpack_from("<I", data, field)
    if not 4 <= offset <= len(data) - field - 4:
        raise ValueError("FlatBuffer reference is outside the metadata buffer")
    return field + offset


def _vector(data: bytes, target: int | None) -> range:
    if target is None:
        return range(0)
    length, = struct.unpack_from("<I", data, target)
    end = target + 4 + 4 * length
    if end > len(data):
        raise ValueError("FlatBuffer vector is outside the metadata buffer")
    return range(target + 4, end, 4)


def read_relocation_table(data: bytes, table: int) -> tuple[int, ...]:
    """Read the seven relocation fields with FlatBuffers scalar defaults."""
    formats = ("<B", "<B", "<B", "<I", "<I", "<I", "<Q")
    fields = _fields(data, table, (1, 1, 1, 4, 4, 4, 8))
    return tuple(struct.unpack_from(fmt, data, field)[0] if field is not None else 0
                 for fmt, field in zip(formats, fields, strict=True))


def read_translation_relocations(data: bytes) -> RelocationMetadata:
    if len(data) < 4:
        raise ValueError("Truncated translation metadata")
    root, = struct.unpack_from("<I", data)
    slots = tuple(_target(data, field) for field in _fields(data, root, (4,) * 6))
    vectors = []
    for slot in slots[2:5]:
        tables = (_target(data, field) for field in _vector(data, slot))
        vectors.append(tuple(read_relocation_table(data, table) for table in tables))
    words = tuple(struct.unpack_from("<I", data, field)[0] for field in _vector(data, slots[5]))
    remaining, trampolines, layout = vectors
    return RelocationMetadata(slots[:2], layout, trampolines, remaining, words)


def callsite_span_fits(original: int, translated: int) -> bool:
    """Check the signed range used before Intel collects callsite rows."""
    if translated > original:
        return translated - original < 1 << 31
    return original - translated + 5 < 1 << 31


def callsite_relocations(functions: Iterable[tuple[int, int]], decoded_calls: Iterable[tuple[int, int, int]],
                         recorded_calls: Iterable[tuple[int, int]],
                         eligible_targets: Collection[int]) -> tuple[tuple[int, ...], ...]:
    """Build metadata rows from ordered function RVAs and resolved callsite evidence."""
    decoded = defaultdict(list)
    recorded = defaultdict(list)
    for source, associated_target, decoded_target in decoded_calls:
        if associated_target == decoded_target:
            decoded[decoded_target].append(source)
    for source, target in recorded_calls:
        if target in eligible_targets:
            recorded[target].append(source)
    return tuple((1, 1, 0, new_address, site, site + 1, 4)
                 for address, new_address in functions
                 for site in (*decoded.get(address, ()), *recorded.get(address, ())))
