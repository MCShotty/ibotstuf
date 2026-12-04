"""Function and switch extents in Intel's uncompressed function-discovery cache."""

import struct
from typing import NamedTuple

from .compiler_sections import CompilerSection
from .translation_metadata import _fields, _target, _vector


class DiscoveryRange(NamedTuple):
    rva: int
    size: int
    function: bool


def discovery_ranges(function_sizes, tables_by_owner):
    """Use the surviving function index and each owner's original switch-list order."""
    owners = sorted(function_sizes)
    functions = [DiscoveryRange(rva, function_sizes[rva], True) for rva in owners]
    tables = [DiscoveryRange(address, 128 + 4 * slots, False)
              for owner in owners for address, slots in tables_by_owner.get(owner, ())]
    return (*functions, *tables)


def _tables(payload, slot):
    if len(payload) < 4:
        raise ValueError('Truncated function-discovery payload')
    root, = struct.unpack_from('<I', payload)
    field = _fields(payload, root, (4,) * (slot + 1))[slot]
    return (_target(payload, element) for element in _vector(payload, _target(payload, field)))


def _u64(payload, field):
    return struct.unpack_from('<Q', payload, field)[0] if field is not None else 0


def read_discovery_ranges(payload):
    """Read the third root field of the decompressed FlatBuffer."""
    result = []
    for table in _tables(payload, 2):
        address, size, tag = _fields(payload, table, (8, 8, 1))
        result.append(DiscoveryRange(_u64(payload, address), _u64(payload, size),
                                     bool(payload[tag]) if tag is not None else False))
    return tuple(result)


def read_discovery_pairs(payload):
    """Read the fourth root field, containing pairs of module-relative addresses."""
    return tuple(tuple(_u64(payload, field) for field in _fields(payload, table, (8, 8)))
                 for table in _tables(payload, 3))


def cached_layout(records, loaded):
    """Restore the function prefix and register every subsequent record as a table section."""
    split = next((i for i, row in enumerate(records) if not row.function), len(records))
    functions = tuple((loaded + row.rva, row.size) for row in records[:split])
    tables = tuple(CompilerSection.table(loaded + row.rva, row.size) for row in records[split:])
    return functions, tables
