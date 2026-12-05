"""Follow address-taking and direct reads of the same scalar through Intel's linked PE output."""

import argparse
import gc
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import pefile

from . import audit_intel_pe_packed_data as packed
from .audit_intel_pe_packed_data import data, f


def verify_pair(placements, constants, odd_calls, also_direct):
    skipped, included = placements
    first, second, third = constants
    even_calls = 96 - odd_calls
    for skip_lea, row in zip((True, False), placements, strict=True):
        counts = {first: even_calls, second: even_calls}
        sizes = {first: 4, second: 4}
        if also_direct or not skip_lea:
            counts[third] = odd_calls * (int(also_direct) + int(not skip_lea))
            sizes[third] = 4 if also_direct else 0
        assert dict(row['counts']) == counts and dict(row['object_sizes']) == sizes
        offsets = dict(row['packed_offsets'])
        order = sorted((r for r in counts if counts[r] > 0),
                       key=lambda r: (sizes[r] != 0, -counts[r], r))
        assert row['moved_rvas'] == order
        values = dict(zip(constants, (41, 7, 81), strict=True))
        words = [values[r] for r in order if sizes[r]]
        assert bytes.fromhex(row['section_bytes']) == struct.pack(f'<{len(words)}I', *words) + bytes(8)
        refs = [(op, section, offset) for _, op, section, offset in row['linked_data_references']]
        assert [ref for ref in refs if ref[0] == 'lea'] == [('lea', 'source', third)] * 2
        if also_direct:
            assert refs.count(('add', 'packed', offsets[third])) == 2
        if third in offsets and not also_direct:
            assert offsets[third] == 0
            assert all(offsets[r] == i * 4 for i, r in enumerate(r for r in order if sizes[r]))
        views = row['hardware_views']
        original = views['original']['input_one']
        changed_source = views['source_constants_changed']['input_one']
        changed_packed = views['packed_constants_changed']['input_one']
        assert original[0] == original[1] and changed_packed[0] == original[0]
        assert changed_source[0] != original[0] and changed_source[1] != original[1]
        if also_direct:
            assert changed_source[0] != changed_source[1]
            assert changed_packed[1] != original[1]
        else:
            assert changed_source[0] == changed_source[1] and changed_packed[1] == original[1]
    same_image = skipped['linked_sha256'] == included['linked_sha256']
    same_data = skipped['section_bytes'] == included['section_bytes']
    assert same_image == same_data
    if not also_direct:
        assert same_image
    elif odd_calls == 40:
        assert skipped['moved_rvas'] == [first, second, third]
        assert included['moved_rvas'] == [third, first, second] and not same_image
    return same_image


def audit(dll, cc):
    assert f.compiler.sha(dll.read_bytes()) == f.compiler.REFERENCE_SHA256
    vendor = pefile.PE(str(dll), fast_load=True)
    vendor.parse_data_directories(directories=[1])
    results = []
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        encoder = f.build_encoder(folder)
        for also_direct in (False, True):
            module, raw, section, exports = packed.fixture(folder, cc, '.rdata', through_lea=True, also_direct=also_direct)
            body = module.get_data(section.VirtualAddress, section.Misc_VirtualSize)
            words = struct.pack('<3I', 41, 7, 81)
            assert body.count(words) == 1
            start = section.VirtualAddress + body.index(words)
            constants = (start, start + 4, start + 8)
            decoded = f.compiler.independent_decode(body, section.VirtualAddress)
            for odd_calls in (12, 40, 84, 96):
                calls = []
                for i in range(96):
                    n = 2 * i + int(i < odd_calls)
                    odd_value = 81 + 3 + (81 if also_direct else 0)
                    expected = (((odd_value ^ n) if n & 1 else 48 + n) ^ 53) & 0xffffffff
                    calls.append((n, 0, expected))
                wire, _, _ = f.measure_profile(raw, module, exports, calls, filename=data.MODULE, trace_factory=f.InstructionPaths)
                placements = []
                for skip_lea in (True, False):
                    paired = []
                    for base in f.BASES:
                        paired.append(packed.compare(folder, vendor, module, raw, section, exports, decoded, wire, encoder,
                                                     base, through_lea=True, also_direct=also_direct, skip_lea=skip_lea))
                        gc.collect()
                    assert paired[0] == paired[1]
                    placements.append(paired[0])
                same = verify_pair(placements, constants, odd_calls, also_direct)
                results.append(dict(also_direct=also_direct, odd_calls=odd_calls, module_sha256=f.compiler.sha(raw),
                                    profile_sha256=f.compiler.sha(wire), constants=constants, same_linked_image=same,
                                    skip_lea=placements[0], include_lea=placements[1]))
    return dict(dll_sha256=f.compiler.REFERENCE_SHA256, load_addresses=f.BASES, results=results,
                scope='Two controlled PEs take the address of a scalar in the selected .rdata section. One also reads '
                      'the same scalar directly. The Intel compiler runs with modeled Windows services. Each linked '
                      'arithmetic image and its source execute on x86-64 hardware with independent data copies.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--cc', default=os.environ.get('IBOT_MINGW_CC', 'x86_64-w64-mingw32-gcc'))
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.cc), indent=2, allow_nan=False) + '\n')
