"""Determine which entries from the cross-section call chain reach Intel's frequency filter through discovery."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ

from ibot.reference.amd64_direct_references import direct_reference_candidates
from ibot.reference.branch_profile_writer import write_codeview_profile
from ibot.reference.pe_switch_profile import exception_function_extents
from ibot.reference.profile_records import BRANCH, RANGE, attach_sections, profile_sections, profile_vectors
from .audit_intel_cross_section_frequency import observed_call_chain
from .audit_intel_leaf_candidate_discovery import SectionScanner
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_leaf_profile_filter import ProfileFilter, native_blocks
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profile_section_selection import SectionProfileProbe
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_profile_exchange import MODULE, codeview
from .audit_intel_wrapper_profile import later_filters
from .audit_intel_x86_native_decode import INPUT, NativeX86Decoder
from .audit_package_decoded_function_filter import FILTER


class DiscoveredSections(SectionProfileProbe, ProfileFilter):
    allow_indirect = True

    def __init__(self, translator, raw, section_start, serialized, *, source_image=None, profile_root=None):
        super().__init__(translator)
        self.image = translator if source_image is None else source_image
        self.headers = raw[:self.image.OPTIONAL_HEADER.SizeOfHeaders]
        self.section_start, self.serialized = section_start, serialized
        if profile_root is None:
            assert serialized[4:8] == b'BTF0'
            profile_root, = struct.unpack_from('<I', serialized)
        self.profile_root = profile_root

    def attach_profile(self, loaded, rows):
        saved = self.vm.context_save()
        try:
            vector, sections = self.sections(self.image, self.headers, loaded)
            p, outgoing, _, _ = self.read_sections(vector, self.serialized, self.profile_root, (loaded,), sections)
            self.put(FRAME + 0x2a8, 'Q', p)
            self.attached_profile, self.attached_vector = p, self.get(p + 0x30, '3Q')
            assert {(a - loaded, b - loaded): count for a, targets in outgoing.items()
                    for b, (count, _) in targets.items()} == rows
        finally:
            self.vm.context_restore(saved)

    def attach_ranges(self, profile, loaded, ranges):
        first, last, _ = self.attached_vector
        assert profile == self.attached_profile and self.get(profile + 0x30, '3Q') == self.attached_vector
        assert bytes(self.vm.mem_read(first, last - first)) == b''.join(
            struct.pack('<3Q', loaded + a, loaded + b, count) for a, b, count in ranges)

    def decode(self, raw, loaded, extents, rows):
        windows, functions = super().decode(raw, loaded, extents, rows)
        self.windows = windows
        self.decoded = sorted(functions)
        self.decoded_sizes = {rva: self.get(pointer + 8, 'Q')[0] for rva, pointer in functions.items()}
        return windows, functions


def references(image, entries):
    targets = tuple((entry, entry + 1) for entry in entries)
    decoder = NativeX86Decoder(image)
    rows, spans = [], []
    for start, length in profile_sections(image, 0):
        raw = image.get_data(start, length)
        assert len(raw) == length
        matches = direct_reference_candidates(raw, start, targets)
        spans.append(dict(rva=start, length=length, sha256=hashlib.sha256(raw).hexdigest(), matches=len(matches)))
        for pc, end, dest in matches:
            payload = raw[pc - start:end - start]
            decoder.vm.mem_write(INPUT, payload)
            status, x = decoder.decode(0, len(payload), pc)
            assert not status and x.size == len(payload) and x.target == dest and x.kind in (2, 3, 6)
            rows.append(dict(site=pc, opcode=payload.hex(), kind=x.kind, target=dest, section=start))
    return rows, spans


def open_profile_case(image, raw, base, start, witness):
    guid, age = codeview(image)
    serialized = write_codeview_profile(MODULE, guid, age, witness['source_counts'], ())
    assert hashlib.sha256(serialized).hexdigest() == witness['btf0_sha256']
    root, = struct.unpack_from('<I', serialized)
    wide, narrow = profile_vectors(serialized, root)
    outgoing, _, _ = attach_sections(BRANCH.iter_unpack(wide), RANGE.iter_unpack(narrow), (base,), 0, profile_sections(image, base))
    counts = {(a - base, b - base): n for a, group in outgoing.items() for b, (n, _) in group.items()}
    return DiscoveredSections(image, raw, start, serialized), counts


def compare(image, raw):
    receipt_bytes = (EVIDENCE / 'cross-section-frequency.json').read_bytes()
    previous = json.loads(receipt_bytes)
    assert previous['sha256'] == REFERENCE_SHA256
    base = json.loads((EVIDENCE / 'profile-section-selection.json').read_bytes())['placements'][0]
    origin, calls, outer, inner_call, inner, sizes = observed_call_chain(image)
    rows, spans = references(image, (outer, inner))
    outside = {r['site'] for r in rows if r['kind'] == 6 and r['target'] == outer}
    assert outside == set(calls) and all(r['section'] == origin.VirtualAddress for r in rows if r['site'] in outside)
    jump, = (r for r in rows if r['target'] == outer and r['kind'] != 6)
    assert jump['kind'] == 2
    main = image.get_section_by_rva(outer)
    assert main.VirtualAddress == jump['section'] == image.get_section_by_rva(inner).VirtualAddress
    eligible_extents = tuple(span for a, _ in profile_sections(image, 0)
                             for span in exception_function_extents(image, image.get_section_by_rva(a)))
    prior_index = json.loads((EVIDENCE / 'pe-switch-profile.json').read_bytes())['packaged_image']['runs']
    digest = hashlib.sha256(b''.join(struct.pack('<2I', *row) for row in eligible_extents)).hexdigest()
    assert all(r['index_sha256'] == digest and r['extents'] == len(eligible_extents) for r in prior_index)
    assert (inner, inner + sizes[inner]) in eligible_extents and all(not a <= outer < b for a, b in eligible_extents)
    start, end = main.VirtualAddress, (outer + sizes[outer] + 15) & -16
    prefix = image.get_data(start, end - start)
    extents = [(a, b) for a, b in eligible_extents if start <= a < end]
    results = []
    for witness in previous['cases']:
        if witness['mode'] != 'original_sections':
            continue
        probe, counts = open_profile_case(image, raw, base, start, witness)
        frequency_inputs = []

        def at_filter(vm, pc, length, data):
            for address, function in probe.read_index(FRAME + 0xc0):
                blocks, _ = native_blocks(probe, function, base)
                hits = [(a, b.start, b.initial_count) for b in blocks for a in (outer, inner) if b.start <= a < b.end]
                frequency_inputs.append(dict(rva=address - base, maximum=max(b.initial_count for b in blocks), target_blocks=hits))

        site = probe.base + FILTER
        probe.vm.hook_add(UC_HOOK_CODE, at_filter, begin=site, end=site)
        freq = probe.apply(prefix, base, extents, counts, (), {}, {}, False)
        assert [f['rva'] for f in frequency_inputs if f['maximum'] > previous['frequency_threshold']] == list(freq['retained_rvas'])
        selected = tuple(a for a, _, _ in probe.windows)
        admitted = tuple(a for a, _, yes in probe.windows if yes)
        assert outer not in selected and inner in admitted and inner in probe.decoded
        survivors = later_filters(probe, base)['surviving']
        assert (inner in freq['retained_rvas']) == witness['same_section_callee']['passed']
        assert outer not in survivors and (inner in survivors) == (inner in freq['retained_rvas'])
        n = witness['observed_calls_at_each_level']
        results.append(dict(calls=n, btf0_sha256=witness['btf0_sha256'], candidates=selected, windows_admitted=admitted,
                            decoded=probe.decoded, sizes=probe.decoded_sizes, window_outputs=probe.window_outputs, frequency_inputs=frequency_inputs,
                            frequency_survivors=freq['retained_rvas'], later_survivors=survivors))
        if n == 11:
            scanner = SectionScanner(image)
            small_start = origin.VirtualAddress
            scanner.vm.mem_map(base + small_start, 4096, UC_PROT_READ)
            small = scanner.scan(origin.get_data()[:origin.Misc_VirtualSize], small_start, base, counts, allow_indirect=True)
            assert small['distinct_direct_targets'] == 1 and small['final'] == ()
            scanner.vm.mem_map(base + 0x4000, ((end + 4095) & -4096) - 0x4000, UC_PROT_READ)
            first = scanner.scan(prefix, start, base, counts, allow_indirect=True)
            assert first['final'] == selected and inner in first['call_seeds']
    return dict(sha256=REFERENCE_SHA256, frequency_receipt_sha256=hashlib.sha256(receipt_bytes).hexdigest(),
                image_reference_search=spans, xed_references=rows, exception_index_sha256=digest, small_section_scan=small,
                prefix_rvas=(start, end), prefix_sha256=hashlib.sha256(prefix).hexdigest(), prefix_scan=first, results=results,
                scope=['All three eligible PE sections searched bytewise for direct transfer encodings to the two exact entries',
                       'Original section scanner on the complete outer callers section and on the main text prefix containing the inner call and both targets',
                       'Measured profiles from checkpoint 624, native full-section attachment, discovery, decode, frequency and later filters in the measured prefix',
                       'The raw target search covers the entire pinned image’s eligible code. Native candidate-window and frequency results cover the stated prefix'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    raw = args.dll.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel translator')
    image = pefile.PE(data=raw, fast_load=True)
    image.parse_data_directories(directories=[1, 6])
    args.out.write_text(json.dumps(compare(image, raw), indent=2) + '\n')


if __name__ == '__main__':
    main()
