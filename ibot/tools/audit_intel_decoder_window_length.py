"""Reproduce Intel's decode-window cutoff and distinguish it from a decoded function's length."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from uuid import NAMESPACE_OID, uuid5

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.branch_profile_writer import write_codeview_profile
from ibot.reference.direct_function_discovery import decoder_window
from ibot.reference.profile_records import profile_sections
from .audit_intel_independent_pe_selection import NAME, build, codeview, native_extents, sample, select
from .audit_intel_leaf_decode_windows import DECODE_BODY, FRAME, DecodeWindowProbe
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL


LOOKUP, REJECT = 0x1a34bd, 0x1a679d
SPANS = dict(failure_lookup=(LOOKUP, 0x1a3558), failure_position_diagnostic=(0x1a366b, 0x1a36b6),
             clip_end_and_test_length=(0x1a36f8, DECODE_BODY))


def isolated_windows(image):
    probe = DecodeWindowProbe(image)
    ctx, end_value, options, flag = (probe.reserve(n) for n in (0x300, 8, 0x290, 0x38))
    probe.put(probe.base + OPTIONS_GLOBAL, 'Q', options)
    probe.put(options + 0x1c8, 'Q', flag)
    probe.put(FRAME + 0x2a8, 'Q', ctx)
    probe.put(FRAME + 0x288, 'Q', end_value)
    stop = probe.base + DECODE_BODY
    probe.vm.hook_add(UC_HOOK_CODE, lambda vm, pc, size, data: vm.emu_stop(), begin=stop, end=stop)
    positions = ((), (-1,), (0,), (1,), (7,), (8,), (9,), (16,), (17,), (-1, 7, 8), (-1, 8, 9), (16, 17))
    widths = (0, 1, 4, 7, 8, 9, 15, 16, 17, 32)
    placements = []
    for base in BASES:
        rows = []
        for offsets in positions:
            tree = ctx + 0x238
            probe.tree(tree, 0x28)
            start = base + 0x1000
            probe.put(FRAME + 0x2c0, 'Q', start)
            for offset in reversed(offsets):
                key, result = probe.reserve(8), probe.reserve(16)
                probe.put(key, 'Q', start + offset)
                probe.call(0x16d7b0, tree, result, key)
            assert probe.keys(tree, start) == offsets
            for width in widths:
                probe.put(end_value, 'Q', start + width)
                probe.vm.reg_write(reg.UC_X86_REG_RSP, FRAME - 0x80)
                probe.vm.reg_write(reg.UC_X86_REG_RBP, FRAME)
                probe.vm.emu_start(probe.base + LOOKUP, probe.base + REJECT, count=30_000)
                pc = probe.vm.reg_read(reg.UC_X86_REG_RIP) - probe.base
                assert pc in (DECODE_BODY, REJECT)
                effective, = probe.get(end_value, 'Q')
                expected = decoder_window(start, start + width, tuple(start + x for x in offsets))
                assert (effective, pc == DECODE_BODY) == expected
                rows.append((offsets, width, effective - start, pc == DECODE_BODY))
        placements.append(rows)
    assert placements[0] == placements[1]
    return placements[0]


def omit_leaf_extent(raw, original, leaf):
    directory = original.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    records = list(struct.iter_unpack('<3I', original.get_data(directory.VirtualAddress, directory.Size)))
    remaining = [row for row in records if row[0] != leaf]
    assert len(remaining) == len(records) - 1
    offset = original.get_offset_from_rva(directory.VirtualAddress)
    data = bytearray(raw)
    data[offset:offset + directory.Size] = b''.join(struct.pack('<3I', *row) for row in remaining) + bytes(12)
    struct.pack_into('<I', data, directory.get_field_absolute_offset('Size'), 12 * len(remaining))
    cv, = original.DIRECTORY_ENTRY_DEBUG
    guid = uuid5(NAMESPACE_OID, hashlib.sha256(data).hexdigest())
    data[cv.struct.PointerToRawData + 4:cv.struct.PointerToRawData + 20] = guid.bytes_le
    changed = pefile.PE(data=bytes(data), fast_load=True)
    struct.pack_into('<I', data, changed.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'), changed.generate_checksum())
    image = pefile.PE(data=bytes(data), fast_load=True)
    image.parse_data_directories(directories=[3, 6])
    assert len(image.DIRECTORY_ENTRY_EXCEPTION) == len(remaining) and codeview(image) == (guid, 1)
    assert profile_sections(original, 0) == profile_sections(image, 0)
    assert all(original.get_data(a, n) == image.get_data(a, n) for a, n in profile_sections(image, 0))
    return bytes(data), image


def linked_programs(translator):
    rows = []
    with TemporaryDirectory() as directory:
        for padding in (0, 3, 4):
            declared = 4 + padding
            raw, source = build(Path(directory), padding)
            leaf = sample(source, BASES[0], 1)[3][1][1]
            variant = omit_leaf_extent(raw, source, leaf)
            for exact, (data, image) in ((True, (raw, source)), (False, variant)):
                placements = []
                for base in BASES:
                    branches, intervals, returns, _ = sample(image, base, 21)
                    wire = write_codeview_profile(NAME, *codeview(image), [(*e, n, 0) for e, n in sorted(branches.items())],
                                                  [(*e, n) for e, n in sorted(intervals.items())])
                    extents = native_extents(translator, image, base)
                    leaves = []

                    def capture(probe):
                        for entry, requested, effective, passed in probe.decode_gates:
                            if entry == leaf:
                                leaves.append(dict(requested=requested - entry, effective=effective - entry, entered=passed,
                                                   registered_size=probe.decoded_sizes.get(entry)))

                    root, = struct.unpack_from('<I', wire)
                    sections = select(translator, data, image, base, extents, wire, root, observe_section=capture)
                    detail, = leaves
                    assert (leaf in dict(sections[0]['exception_extents'])) == exact
                    assert detail['requested'] == detail['effective'] == (declared if exact else 8)
                    assert detail['entered'] == (detail['effective'] >= 8)
                    assert detail['registered_size'] == (declared if detail['entered'] else None)
                    assert (leaf in sections[0]['final']) == detail['entered']
                    assert dict(sections[0]['block_count_maxima']).get(leaf) == (21 if detail['entered'] else None)
                    placements.append(dict(**detail, retained=leaf in sections[0]['final'],
                                           maximum=dict(sections[0]['block_count_maxima']).get(leaf),
                                           profile_sha256=hashlib.sha256(wire).hexdigest(), returns=returns))
                assert placements[0] == placements[1]
                rows.append(dict(body_size=declared, leaf_extent_present=exact, leaf_rva=leaf,
                                 pe_sha256=hashlib.sha256(data).hexdigest(), **placements[0]))
    return rows


def audit(path):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Expected the pinned translator')
    image = pefile.PE(data=raw, fast_load=True)
    image.parse_data_directories(directories=[1])
    code, ranges = observe_instruction_ranges(path, image, SPANS)
    assert code[0x1a371b].op_str == 'rax, 8' and code[0x1a371f].op_str == hex(REJECT)
    assert image.get_string_at_rva(rip_target(code[0x1a368e], 1)) == b'(first_failure_position > cur_begin) && (first_failure_position < next_begin)'
    sizes = isolated_windows(image)
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, load_addresses=BASES, decisions=len(sizes) * len(BASES),
                size_columns=['failure_offsets', 'proposed_length', 'effective_length', 'entered_decoder'],
                size_controls=sizes, linked_programs=linked_programs(image))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + '\n')


if __name__ == '__main__':
    main()
