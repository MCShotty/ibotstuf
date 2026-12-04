"""Stage bound x86 jump tables for the iBOT relocation consumer."""

from collections.abc import Iterable
from dataclasses import dataclass

from .x86_relaxation import x86_nop_padding


@dataclass(frozen=True, slots=True)
class RelativeJumpTable:
    source_address: int
    target_offsets: tuple[int | None, ...]
    image_relative: bool = False


@dataclass(frozen=True, slots=True)
class AbsoluteJumpTable:
    source_address: int
    target_offsets: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class JumpTableSymbol:
    source_address: int


@dataclass(frozen=True, slots=True)
class RelativeCodeFixup:
    """A local x86 displacement. The PC bias is the distance from the field to the next instruction."""
    instruction_offset: int
    field_offset: int
    width: int
    target: int | JumpTableSymbol
    pc_bias: int | None = None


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
                      instruction_relocations: Iterable[tuple[int, ...] | RelativeCodeFixup] = ()) -> StagedJumpTables:
    """Append tables in source-address order using the writer's initialized state.

    Targets are offsets from the translated base. The writer copies zero
    placeholders for each slot and queues table fixups after code fixups.
    Absolute slots are eight bytes. Relative slots are four bytes and
    take either the table or the original image as their anchor. A relative
    slot with an unbound destination keeps its four zero bytes.
    Code fixups can name a table by its source address or a code label by
    its placed offset. A symbolic code field is copied as a zero placeholder.
    Already constructed instruction relocation rows retain their supplied bytes.
    """
    data = bytearray(code)
    offsets, table_rows = {}, []
    for table in sorted(tables, key=lambda t: t.source_address):
        if table.source_address in offsets:
            raise ValueError("duplicate source table address")
        # The block writer's x86 NOPs agree with this encoding for all eight possible gaps.
        data.extend(x86_nop_padding((-len(data)) % 8, features=2, tuning=0))
        start = len(data)
        offsets[table.source_address] = start
        if isinstance(table, AbsoluteJumpTable):
            kind, anchor, width = 0, 0, 8
        else:
            kind, anchor = (5, 0) if table.image_relative else (6, start)
            width = 4
        for target in table.target_offsets:
            slot = len(data)
            if slot > 0xFFFFFFFF:
                raise ValueError("jump table layout offset exceeds the PE RVA range")
            if target is None:
                if isinstance(table, AbsoluteJumpTable):
                    raise ValueError("An absolute jump table requires a bound destination")
            else:
                if not 0 <= target <= 0xFFFFFFFF:
                    raise ValueError("jump table layout offset exceeds the PE RVA range")
                table_rows.append((kind, 1, 1, target, slot, slot, anchor))
            data.extend(bytes(width))

    code_rows = []
    for fixup in instruction_relocations:
        if not isinstance(fixup, RelativeCodeFixup):
            code_rows.append(fixup)
            continue
        start, width = fixup.instruction_offset, fixup.width
        field = start + fixup.field_offset
        bias = width if fixup.pc_bias is None else fixup.pc_bias
        if width not in (1, 4) or not 0 <= start <= field <= 0xFFFFFFFF or bias < width or field + bias > len(code):
            raise ValueError("invalid local x86 displacement field")
        target = fixup.target
        if isinstance(target, JumpTableSymbol):
            if target.source_address not in offsets:
                raise ValueError(f"unbound jump table at {target.source_address:#x}")
            target = offsets[target.source_address]
        if not 0 <= target <= 0xFFFFFFFF:
            raise ValueError("local target exceeds the PE RVA range")
        data[field:field + width] = bytes(width)
        code_rows.append((3 if width == 1 else 1, 1, 1, target, start, field, bias))
    return StagedJumpTables(bytes(data), tuple(offsets.items()), (*code_rows, *table_rows))


def append_promotion_target_slots(staged: StagedJumpTables, targets: Iterable[int], *,
                                  relocation_flag: bool = False) -> StagedJumpTables:
    """Append the writer's eight-byte kind-one function records for laid-out local targets."""
    data = bytearray(staged.data)
    rows = list(staged.relocations)
    for target in targets:
        data.extend(x86_nop_padding((-len(data)) % 8, features=2, tuning=0))
        slot = len(data)
        if not 0 <= target <= 0xFFFFFFFF or slot > 0xFFFFFFFF:
            raise ValueError("promotion target or slot exceeds the PE RVA range")
        data.extend(bytes(8))
        if not relocation_flag:
            rows.append((0, 1, 1, target, slot, slot, 0))
    return StagedJumpTables(bytes(data), staged.table_offsets, tuple(rows))


def stage_relative_jump_tables(code: bytes, tables: Iterable[RelativeJumpTable]) -> StagedJumpTables:
    """Append bound four-byte relative tables and return their layout fixups."""
    return stage_jump_tables(code, tables)
