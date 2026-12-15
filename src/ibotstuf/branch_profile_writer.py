"""Clean-room BTF0 FlatBuffers profile writer keyed by module name and SHA-512 hash."""

from __future__ import annotations

from collections.abc import Sequence
import struct

from .profile_records import BRANCH, RANGE


def write_file_hash_profile(
    module_name: str,
    file_sha512: bytes,
    branches: Sequence[tuple[int, int, int, int]] | Sequence[tuple[int, int, int, int, int]] = (),
    intervals: Sequence[tuple[int, int, int]] | Sequence[tuple[int, int, int, int]] = (),
    *,
    profile_version: int = 1,
) -> bytes:
    """Serialize a clean-room BTF0 FlatBuffers profile compatible with read_gtr0_payload."""
    from .binary_anatomy import CleanFlatBufferBuilder

    if len(file_sha512) != 64:
        raise ValueError(f"Expected 64-byte SHA-512 digest, got {len(file_sha512)} bytes")

    branch_chunks: list[bytes] = []
    for row in branches:
        if len(row) == 4:
            branch_chunks.append(BRANCH.pack(row[0], row[1], row[2], row[3], 0))
        elif len(row) == 5:
            branch_chunks.append(BRANCH.pack(*row))
        else:
            raise ValueError(f"Expected 4- or 5-tuple branch record, got {len(row)} items")

    range_chunks: list[bytes] = []
    for row in intervals:
        if len(row) == 3:
            range_chunks.append(RANGE.pack(row[0], row[1], row[2], 0))
        elif len(row) == 4:
            range_chunks.append(RANGE.pack(*row))
        else:
            raise ValueError(f"Expected 3- or 4-tuple range record, got {len(row)} items")

    fbb = CleanFlatBufferBuilder()
    branches_vec = fbb.create_byte_vector(b"".join(branch_chunks))
    ranges_vec = fbb.create_byte_vector(b"".join(range_chunks))

    mname_off = fbb.create_string(module_name)
    hash_off = fbb.create_byte_vector(file_sha512)
    fbb.start_table()
    fbb.add_offset(6, hash_off)
    fbb.add_offset(4, mname_off)
    desc_table = fbb.end_table()

    fbb.start_table()
    fbb.add_offset(6, desc_table)
    mod_entry = fbb.end_table()

    mods_vec = fbb.create_offset_vector((mod_entry,))

    fbb.start_table()
    fbb.add_offset(10, ranges_vec)
    fbb.add_offset(8, branches_vec)
    fbb.add_offset(6, mods_vec)
    fbb.add_u32(4, profile_version, default=0)
    root = fbb.end_table()
    return fbb.finish(root, b"BTF0")
