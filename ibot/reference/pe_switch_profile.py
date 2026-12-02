"""Locate a sampled AMD64 switch using its input PE exception directory and replay its profile."""

from bisect import bisect_right
import struct
import subprocess

from .raw_pic_layout import lay_out_relative_switch, read_relative_switch


def exception_function_extents(image, section):
    """Rebuild Intel's source extent index for one executable section of an AMD64 PE."""
    if image.FILE_HEADER.Machine != 0x8664 or section is None or not section.Characteristics & 0x20000000:
        return ()
    directories = image.OPTIONAL_HEADER.DATA_DIRECTORY
    if len(directories) <= 3 or not directories[3].Size:
        return ()
    directory = directories[3]
    data = image.get_data(directory.VirtualAddress, directory.Size)
    if len(data) != directory.Size or len(data) % 12:
        raise ValueError("Incomplete AMD64 runtime function directory")
    rows = [(start, end, hdr) for start, end, hdr in struct.iter_unpack("<3I", data) if start and end]
    first = section.VirtualAddress
    limit = first + section.Misc_VirtualSize
    extents = []
    i = 0
    while i < len(rows):
        start, end, _ = rows[i]
        i += 1
        if start > limit:
            break
        if start < first or end > limit:
            continue
        while i < len(rows):
            child, child_end, header = rows[i]
            flag = image.get_data(header, 1)
            if len(flag) != 1:
                raise ValueError("Missing AMD64 unwind header")
            if flag[0] & 0x38 != 0x20:
                break
            i += 1
            # Intel advances past the first noncontiguous chained row before finishing this extent.
            if child != end:
                break
            end = child_end
        extents.append((start, end))
    return tuple(extents)


def extent_at(extents, rva):
    index = bisect_right(extents, rva, key=lambda extent: extent[0]) - 1
    if index >= 0 and rva < extents[index][1]:
        return extents[index]
    return None


def replay_sampled_switch(tool, image, loaded, sample, profiles, registers):
    rva = sample - loaded
    section = image.get_section_by_rva(rva) if rva >= 0 else None
    extent = extent_at(exception_function_extents(image, section), rva)
    if extent is None:
        return None
    first, end = extent
    start = loaded + first
    code = image.get_data(first, end - first)
    if len(code) != end - first:
        raise ValueError("Incomplete source function in PE")
    switch = read_relative_switch(tool, code, start, lambda addr, size: image.get_data(addr - loaded, size), registers)
    outputs = []
    for profile in profiles:
        visits = {pc - start: count for pc, count in profile["visits"]}
        edges = {(a - start, b - start): count for a, b, count in profile["edges"]}
        order, _, staged, data = lay_out_relative_switch(switch, visits, edges, quality=profile["quality"])
        outputs.append(dict(order=order, table_offset=staged.table_offsets[0][1], section=data.hex()))
    return dict(extent=extent, table_rva=switch.table - loaded, profiles=outputs)


if __name__ == "__main__":
    import argparse
    import json
    from pathlib import Path

    import pefile

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--encoder", type=Path, required=True)
    args = parser.parse_args()
    rows = subprocess.check_output([args.encoder, "--registers"], text=True).splitlines()
    registers = {int(idx): name for idx, name in map(str.split, rows)}
    results = []
    for case in json.loads(args.input.read_bytes()):
        pe = pefile.PE(str(args.input.parent / case["image"]), fast_load=True)
        results.append(replay_sampled_switch(args.encoder, pe, case["loaded"], case["sample"], case["profiles"], registers))
    print(json.dumps(results))
