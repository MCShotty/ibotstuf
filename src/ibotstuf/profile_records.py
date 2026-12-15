"""Clean-room BTF0 LBR branch and basic-block range vector decoders."""

from __future__ import annotations

import struct

# 40-byte LBR branch record: (from_rva, to_rva, taken_count, mispredict_count, flags)
BRANCH = struct.Struct("<5Q")

# 32-byte LBR fallthrough range record: (start_rva, end_rva, execution_count, flags)
RANGE = struct.Struct("<4Q")


def _read_byte_vector(data: bytes | bytearray | memoryview, field_pos: int | None) -> memoryview:
    if field_pos is None:
        return memoryview(b"")
    rel_off, = struct.unpack_from("<I", data, field_pos)
    vec_pos = field_pos + rel_off
    vec_len, = struct.unpack_from("<I", data, vec_pos)
    start = vec_pos + 4
    end = start + vec_len
    if end > len(data):
        raise ValueError(f"BTF0 byte vector out of bounds: {start}..{end} > {len(data)}")
    return memoryview(data)[start:end]


def profile_vectors(data: bytes | bytearray | memoryview, trace_table: int) -> tuple[memoryview, memoryview]:
    """Extract raw (branches_bytes, ranges_bytes) spans from a BTF0 root FlatBuffers table."""
    vtable_rel, = struct.unpack_from("<i", data, trace_table)
    vtable_pos = trace_table - vtable_rel
    if vtable_pos < 0 or vtable_pos + 4 > len(data):
        raise ValueError(f"BTF0 vtable out of bounds at {vtable_pos}")
    vtable_len, table_len = struct.unpack_from("<2H", data, vtable_pos)
    if vtable_pos + vtable_len > len(data) or trace_table + table_len > len(data):
        raise ValueError("BTF0 table/vtable exceeds buffer length")

    def _field(voff: int) -> int | None:
        if voff + 2 > vtable_len:
            return None
        off, = struct.unpack_from("<H", data, vtable_pos + voff)
        return None if off == 0 else trace_table + off

    # BTF0 root table vtable layout:
    #   voff 4: profile_version (u32)
    #   voff 6: modules (vector<Offset<ModuleEntry>>)
    #   voff 8: branches (vector<uint8>, 40-byte BRANCH rows)
    #   voff 10: ranges (vector<uint8>, 32-byte RANGE rows)
    branches = _read_byte_vector(data, _field(8))
    ranges = _read_byte_vector(data, _field(10))
    return branches, ranges
