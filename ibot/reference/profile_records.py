"""Decode Intel's two profile record vectors and attach rows to an image section."""

from collections import defaultdict
import struct

from .translation_metadata import _fields, _target


BRANCH = struct.Struct("<2I4Q")
RANGE = struct.Struct("<2I3Q")
U64_MAX = (1 << 64) - 1


def profile_vectors(data, root):
    """Return the raw branch and range record spans from a verified profile table."""
    _, _, branch, interval = _fields(data, root, (4, 4, 4, 4))
    spans = []
    for field, layout in ((branch, BRANCH), (interval, RANGE)):
        start = _target(data, field)
        if start is None:
            spans.append(memoryview(b""))
            continue
        count, = struct.unpack_from("<I", data, start)
        end = start + 4 + layout.size * count
        if end > len(data):
            raise ValueError("Invalid profile record vector extent")
        spans.append(memoryview(data)[start + 4:end])
    return tuple(spans)


def attach_section(branches, ranges, module_bases, module, start, length):
    """Build outgoing, incoming, and range profiles in native encounter order."""
    return attach_sections(branches, ranges, module_bases, module, ((start, length),))


def profile_sections(image, loaded):
    """Return the loaded start and virtual size of each section selected by the profile loader."""
    return tuple((loaded + section.VirtualAddress, section.Misc_VirtualSize) for section in image.sections
                 if (section.Characteristics & 0xa0000020) == 0x20000020)


def attach_sections(branches, ranges, module_bases, module, sections):
    """Accumulate the profile in PE section order. Each matching section contributes the row once."""
    sections = tuple(sections)

    def admitted(rows):
        if len(sections) > 1:
            rows = tuple(rows)
        for start, length in sections:
            end = start + length
            for source_module, target_module, source_rva, target_rva, *counts in rows:
                if module not in (source_module, target_module) or max(source_module, target_module) >= len(module_bases):
                    continue
                source = (module_bases[source_module] + source_rva) & U64_MAX
                target = (module_bases[target_module] + target_rva) & U64_MAX
                if start <= source < end or start <= target < end:
                    yield source, target, *counts

    outgoing, incoming = defaultdict(dict), defaultdict(dict)
    for source, target, count, miss in admitted(branches):
        old_count, old_miss = outgoing[source].get(target, (0, U64_MAX))
        merged_miss = miss if old_miss == U64_MAX else old_miss
        if old_miss != U64_MAX and miss != U64_MAX:
            merged_miss = (old_miss + miss) & U64_MAX
        outgoing[source][target] = ((old_count + count) & U64_MAX, merged_miss)
        old_count, old_miss = incoming[target].get(source, (0, 0))
        incoming[target][source] = ((old_count + count) & U64_MAX, (old_miss + miss) & U64_MAX)
    return dict(outgoing), dict(incoming), list(admitted(ranges))
