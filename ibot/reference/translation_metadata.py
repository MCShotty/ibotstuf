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


class TranslationFile(NamedTuple):
    header_size: int
    uncompressed_size: int
    compression: int
    build: bytes
    build_id: bytes
    header_flags: int
    identity_type: int
    identity: bytes
    strings: tuple[bytes, bytes]
    compressed: bytes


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


def apply_runtime_relocations(
    image: bytearray,
    layout: Iterable[tuple[int, ...]],
    trampolines: Iterable[tuple[int, ...]],
    original_base: int,
    translated_base: int,
    *,
    static: bool = False,
) -> bool:
    """Apply the writer's layout and trampoline fixups to a private buffer."""
    address_mask = (1 << 64) - 1
    static_pairs: dict[int, int] = {}

    def signed_displacement(value: int, width: int) -> int | None:
        value &= address_mask
        if value & (1 << 63):
            value -= 1 << 64
        limit = 1 << (width * 8 - 1)
        return value if -limit <= value < limit else None

    def write_displacement(position: int, displacement: int, width: int) -> bool:
        value = signed_displacement(displacement, width)
        if value is None:
            return False
        struct.pack_into("<b" if width == 1 else "<i", image, position, value)
        return True

    for kind, _, _, target, _, position, addend in layout:
        if kind in (1, 3):
            value = target - position - addend
        elif kind in (4, 5):
            value = translated_base - original_base + target
        elif kind == 6:
            value = target - addend
        else:
            return False
        if not write_displacement(position, value, 1 if kind == 3 else 4):
            return False
        if static and kind == 1:
            static_pairs.setdefault(target, position)

    for kind, _, _, target, _, position, addend in trampolines:
        address = original_base + target
        if kind == 0:
            if not static:
                struct.pack_into("<Q", image, position, address & address_mask)
            elif position in static_pairs:
                jump = (static_pairs[position] - 2) & 0xFFFFFFFF
                displacement = signed_displacement(target - translated_base - jump - 5, 4)
                if displacement is None:
                    raise OverflowError("Static trampoline displacement exceeds signed 32 bits")
                struct.pack_into("<BiB", image, jump, 0xE9, displacement, 0x90)
        elif kind == 1:
            if not write_displacement(position, address - translated_base - position - addend, 4):
                return False
        else:
            return False
    return True


def rebase_static_exception_words(
    image: bytearray,
    word_offsets: Iterable[int],
    function_ranges: Iterable[tuple[int, int]],
    translated_rva: int,
) -> tuple[int, ...]:
    """Rebase static exception words and return the RVAs the writer checks."""
    offsets = tuple(word_offsets)
    mask = (1 << 32) - 1
    limit = (translated_rva + len(image)) & mask
    checked = []

    def check_words(position: int, count: int) -> tuple[int, ...]:
        values = struct.unpack_from(f"<{count}I", image, position)
        checked.extend(values)
        return values

    for offset in offsets:
        value, = struct.unpack_from("<I", image, offset)
        struct.pack_into("<I", image, offset, (value + translated_rva) & mask)
    for offset in offsets:
        check_words(offset, 1)

    for start, end in function_ranges:
        if end - start < 12:
            continue
        _, _, unwind = check_words(start, 3)
        if not translated_rva <= unwind < limit:
            continue
        index = unwind - translated_rva
        if index + 4 > len(image):
            continue
        flags = image[index] >> 3
        payload = index + 4 + ((2 * image[index + 2] + 2) & -4)
        if flags & 3:
            for position in (payload, payload + 4):
                if position + 4 <= len(image):
                    check_words(position, 1)
        if flags & 4 and payload + 12 <= len(image):
            check_words(payload, 3)
    return tuple(checked)


def _image_identity(data: bytes) -> tuple[int, bytes]:
    if len(data) < 4:
        raise ValueError("Truncated image identity")
    root, = struct.unpack_from("<I", data)
    kind_field, payload_field = _fields(data, root, (1, 4))
    kind = data[kind_field] if kind_field is not None else 0
    target = _target(data, payload_field)
    if kind == 1 and target is not None:
        prefix, tail = _fields(data, target, (16, 4))
        if prefix is not None:
            return kind, data[prefix:prefix + 16] + (data[tail:tail + 4] if tail is not None else bytes(4))
    if kind == 2 and target is not None and target + 64 <= len(data):
        return kind, data[target:target + 64]
    raise ValueError("Unrecognized image identity payload")


def _header_string(data: bytes) -> bytes:
    if len(data) < 8:
        raise ValueError("Truncated header string")
    size, = struct.unpack_from("<Q", data)
    if ((size + 15) & -8) != len(data):
        raise ValueError("Invalid header string length")
    return data[8:8 + size]


def read_translation_file(data: bytes) -> TranslationFile:
    """Read an original AGLF v4 image header and its framed compressed bytes."""
    if len(data) < 96 or data[:8] != b"AGLF\x04\0\0\0":
        raise ValueError("Expected an AGLF version 4 image")
    uncompressed, framed_size, compression, build, build_id, extension_size, flags = struct.unpack_from(
        "<3Q8s16sQH", data, 16,
    )
    end = 72 + extension_size
    if extension_size < 16 or extension_size % 8 or framed_size < 8 or end + framed_size != len(data):
        raise ValueError("Invalid AGLF header or payload length")
    sections = []
    offset = 80
    for _ in range(3):
        if offset > end - 16:
            raise ValueError("Truncated AGLF extension record")
        length, = struct.unpack_from("<Q", data, offset)
        offset += 8
        if not 0 < length <= end - offset - 8 or length % 8:
            raise ValueError("Invalid AGLF extension record length")
        sections.append(data[offset:offset + length])
        offset += length
    if offset != end - 8 or data[offset:end] != bytes(8):
        raise ValueError("Invalid AGLF extension terminator")
    compressed_size, original_size = struct.unpack_from("<2I", data, end)
    if compressed_size != framed_size - 8 or original_size != uncompressed:
        raise ValueError("Inconsistent AGLF compressed lengths")
    kind, identity = _image_identity(sections[0])
    strings = (_header_string(sections[1]), _header_string(sections[2]))
    return TranslationFile(end, uncompressed, compression, build, build_id, flags, kind, identity,
                           strings, data[end + 8:])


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
