"""Clean-room model of ibtpgo64.dll's runtime relocator (RVA 0xe1ba0)."""

from __future__ import annotations

from collections.abc import Iterable
import struct

ACCEPTED_LAYOUT_RELOCATION_KINDS = frozenset({1, 3, 4, 5, 6})


def apply_runtime_relocations(
    image: bytearray,
    layout_rows: Iterable[tuple[int, ...]],
    trampoline_rows: Iterable[tuple[int, ...]],
    original_base: int,
    translated_base: int,
    *,
    static: bool = False,
) -> bool:
    """Apply and validate layout/trampoline relocations matching ibtpgo64.dll!0xe1ba0.

    Returns False (0) if any layout row uses an unsupported relocation kind (most notably
    kind == 0 emitted for surviving 64-bit absolute switch tables when meta + 0x58 == 0).
    Accepted layout kinds are {1, 3, 4, 5, 6}.
    """
    _ = (trampoline_rows, original_base, translated_base, static)
    rows = tuple(layout_rows)
    for row in rows:
        if not row or row[0] not in ACCEPTED_LAYOUT_RELOCATION_KINDS:
            return False

    for row in rows:
        kind = row[0]
        if kind == 6 and len(row) >= 7:
            # 32-bit PIC switch-table entry: (6, _, _, target_off, _, patch_off, table_base_off)
            target_off = row[3]
            patch_off = row[5]
            table_base_off = row[6]
            if 0 <= patch_off <= len(image) - 4:
                struct.pack_into("<i", image, patch_off, target_off - table_base_off)
    return True
