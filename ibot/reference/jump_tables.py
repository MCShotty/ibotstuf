"""Stage bound x86 jump tables for the iBOT relocation consumer."""

from collections.abc import Iterable
from dataclasses import dataclass

from .x86_relaxation import x86_nop_padding


@dataclass(frozen=True, slots=True)
class RelativeJumpTable:
    source_address: int
    target_offsets: tuple[int, ...]
    image_relative: bool = False


@dataclass(frozen=True, slots=True)
class AbsoluteJumpTable:
    source_address: int
    target_offsets: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class StagedJumpTables:
    data: bytes
    table_offsets: tuple[tuple[int, int], ...]
    relocations: tuple[tuple[int, ...], ...]


def absolute_dispatch_relocation(original_base: int, layout_base: int, instruction_offset: int,
                                 displacement_offset: int) -> tuple[int, ...]:
    """Return the layout row for an indexed jump with one absolute table symbol.

    The displacement offset is measured from the instruction start. Intel
    puts the table address in the encoder's private instruction descriptor.
    With this single-symbol expression the emitted row uses the base
    difference alone, truncated to its unsigned 32-bit target field.
    """
    field = instruction_offset + displacement_offset
    if not 0 <= instruction_offset <= field <= 0xFFFFFFFF:
        raise ValueError("jump displacement offset exceeds the PE RVA range")
    return (4, 1, 1, (original_base - layout_base) & 0xFFFFFFFF, instruction_offset, field, 0)


def stage_jump_tables(code: bytes, tables: Iterable[RelativeJumpTable | AbsoluteJumpTable], *,
                      instruction_relocations: Iterable[tuple[int, ...]] = ()) -> StagedJumpTables:
    """Append tables in source-address order using the writer's initialized state.

    Targets are offsets from the translated base. The writer copies zero
    placeholders for each slot and queues table fixups after code fixups.
    Absolute tables use eight-byte slots and layout kind zero. Relative
    tables use four-byte slots anchored to the table or the original image.
    """
    data = bytearray(code)
    offsets, rows = [], list(instruction_relocations)
    for table in sorted(tables, key=lambda t: t.source_address):
        if offsets and table.source_address == offsets[-1][0]:
            raise ValueError("duplicate source table address")
        # The block writer's x86 NOPs agree with this encoding for all eight possible gaps.
        data.extend(x86_nop_padding((-len(data)) % 8, features=2, tuning=0))
        start = len(data)
        offsets.append((table.source_address, start))
        if isinstance(table, AbsoluteJumpTable):
            kind, anchor, width = 0, 0, 8
        else:
            kind, anchor = (5, 0) if table.image_relative else (6, start)
            width = 4
        for target in table.target_offsets:
            slot = len(data)
            if not 0 <= target <= 0xFFFFFFFF or slot > 0xFFFFFFFF:
                raise ValueError("jump table layout offset exceeds the PE RVA range")
            rows.append((kind, 1, 1, target, slot, slot, anchor))
            data.extend(bytes(width))
    return StagedJumpTables(bytes(data), tuple(offsets), tuple(rows))


def stage_relative_jump_tables(code: bytes, tables: Iterable[RelativeJumpTable]) -> StagedJumpTables:
    """Append bound four-byte relative tables and return their layout fixups."""
    return stage_jump_tables(code, tables)
