"""Write a version-one BTF0 branch profile for a PE with a CodeView or file identity."""

import struct
from uuid import UUID

from .profile_records import BRANCH, RANGE


def write_codeview_profile(filename: str, guid: UUID, age: int, branches, intervals) -> bytes:
    """Use (source RVA, target RVA, count, misses) branches and (first RVA, last RVA, count) intervals."""
    if not 0 <= age <= 0xffffffff:
        raise ValueError('Expected a 32-bit CodeView age')
    return _write_profile(filename, guid, age, branches, intervals)


def write_file_hash_profile(filename: str, file_sha512: bytes, branches, intervals) -> bytes:
    """Identify the profiled PE by the SHA-512 digest of the complete file on disk."""
    if len(file_sha512) != 64:
        raise ValueError('Expected the 64-byte SHA-512 file digest')
    return _write_profile(filename, file_sha512, 0, branches, intervals)


def _write_profile(filename, identity_value, age, branches, intervals):
    if not filename or '\0' in filename:
        raise ValueError('Expected a PE module name')
    name = filename.encode('utf-8')
    data = bytearray(b'\0\0\0\0BTF0')

    def align(alignment, displacement=0):
        data.extend(bytes((-len(data) - displacement) % alignment))

    def table(fields, size, alignment=4):
        # FlatBuffer field offsets are relative to the object. Its first word points back to the vtable.
        align(2)
        vtable = len(data)
        data.extend(struct.pack(f'<{len(fields) + 2}H', 4 + 2 * len(fields), size, *fields))
        align(alignment)
        obj = len(data)
        data.extend(bytes(size))
        struct.pack_into('<i', data, obj, obj - vtable)
        return obj

    def point(field, target):
        struct.pack_into('<I', data, field, target - field)

    def records(field, layout, rows):
        align(8, 4)
        start = len(data)
        point(field, start)
        data.extend(bytes(4))
        for row in rows:
            data.extend(layout.pack(0, 0, *row))
        struct.pack_into('<I', data, start, (len(data) - start - 4) // layout.size)

    root = table((4, 8, 12, 16), 20)
    point(0, root)
    struct.pack_into('<I', data, root + 4, 1)
    modules = len(data)
    point(root + 8, modules)
    data.extend(struct.pack('<2I', 1, 0))
    module = table((0, 4), 8)  # Module index zero uses the schema default.
    point(modules + 4, module)
    codeview = isinstance(identity_value, UUID)
    descriptor = table((4, 0, 0, 8) if codeview else (4, 0, 0, 0, 8), 12)
    point(module + 4, descriptor)
    point(descriptor + 4, len(data))
    data.extend(struct.pack('<I', len(name)) + name + b'\0')
    if codeview:
        identity = table((16, 32), 40, 16)
        struct.pack_into('<16sQ', data, identity + 16, identity_value.bytes_le, age)
    else:
        identity = table((4, 8, 9), 12)
        struct.pack_into('<2B', data, identity + 8, 2, 3)
        align(4)
        point(identity + 4, len(data))
        data.extend(struct.pack('<I', len(identity_value)) + identity_value)
    point(descriptor + 8, identity)
    records(root + 12, BRANCH, branches)
    records(root + 16, RANGE, intervals)
    return bytes(data)
