"""Stage bound four-byte x86 jump tables for the iBOT relocation consumer."""

from collections.abc import Iterable
from dataclasses import dataclass

from .x86_relaxation import x86_nop_padding


@dataclass(frozen=True, slots=True)
class RelativeJumpTable:
    source_address: int
    target_offsets: tuple[int, ...]
    image_relative: bool = False


@dataclass(frozen=True, slots=True)
class StagedJumpTables:
    data: bytes
    table_offsets: tuple[tuple[int, int], ...]
    relocations: tuple[tuple[int, ...], ...]


def stage_relative_jump_tables(code: bytes, tables: Iterable[RelativeJumpTable]) -> StagedJumpTables:
    """Append bound tables in source-address order and return their layout fixups.

    Target offsets are relative to the translated code base. Image-relative
    table words use the original image base. Other words use their own
    table's address. The relocation consumer writes the signed differences.
    """
    data = bytearray(code)
    offsets, rows = [], []
    for table in sorted(tables, key=lambda t: t.source_address):
        if offsets and table.source_address == offsets[-1][0]:
            raise ValueError("duplicate source table address")
        # The block writer's x86 NOPs agree with this encoding for all eight possible gaps.
        data.extend(x86_nop_padding((-len(data)) % 8, features=2, tuning=0))
        start = len(data)
        offsets.append((table.source_address, start))
        kind, anchor = (5, 0) if table.image_relative else (6, start)
        for target in table.target_offsets:
            slot = len(data)
            if not 0 <= target <= 0xFFFFFFFF or slot > 0xFFFFFFFF:
                raise ValueError("jump table layout offset exceeds the PE RVA range")
            rows.append((kind, 1, 1, target, slot, slot, anchor))
            data.extend(bytes(4))
    return StagedJumpTables(bytes(data), tuple(offsets), tuple(rows))
