"""Feed measured BTF0 branch and interval vectors through the original reader and compiler in one CPU image."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn import x86_const as reg

from ibot.reference.profile_records import BRANCH, RANGE, attach_section, profile_vectors
from .audit_intel_leaf_candidate_discovery import decoded_transfers
from .audit_intel_leaf_decode_windows import FRAME
from .audit_intel_leaf_profile_filter import ProfileFilter, measured_transfers
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_module_inlining import BEGIN, exception_function_extents
from .audit_intel_retained_profile_coverage import import_profile, measure_intervals
from .audit_package_profile_records import NEXT_SECTION, READ_RECORDS, RecordAttachmentProbe, reader_fixture
from .audit_package_ranges_to_edges import EXPAND


def normalized(value):
    return json.loads(json.dumps(value))


def checksum(value):
    return hashlib.sha256(json.dumps(value, separators=(',', ':'), sort_keys=True).encode()).hexdigest()


def complete_inputs(image, coverage):
    start, end = coverage['source_span']
    scopes = coverage['expanded_scopes']
    raw = image.get_data(start, end - start)
    extents = [(a, b) for a, b in exception_function_extents(image, image.get_section_by_rva(BEGIN)) if start <= a < end]
    heads = {pc for pc in decoded_transfers(raw, start)[3] if any(a <= pc < b for a, b in scopes)}
    wide = measured_transfers(image, raw, scopes, heads)
    contiguous = measure_intervals(image, raw, start, scopes)
    for (e, branches, _, visits, steps), (e2, intervals, incoming, checked) in zip(wide, contiguous, strict=True):
        assert e == e2 and visits == checked
        for edge, n in incoming.items():
            count = branches.setdefault(edge, n)
            assert count == n
        yield e, raw, extents, branches, intervals, visits, steps


def encode_vectors(branches, intervals):
    branch_vector = b''.join(BRANCH.pack(0, 0, a, b, n, 0) for (a, b), n in sorted(branches.items()))
    range_vector = b''.join(RANGE.pack(0, 0, a, b, n) for a, b, n in intervals)
    data, _ = reader_fixture(branch_vector, range_vector)
    return bytes(data)


class SerializedProfileFilter(ProfileFilter):
    def __init__(self, image, serialized, bounds, *, profile_root=None):
        super().__init__(image)
        self.serialized, self.bounds = serialized, bounds
        self.read_rows, self.reader_sites, self.expansion_profiles = set(), set(), []
        if profile_root is None:
            assert serialized[4:8] == b'BTF0'
            profile_root, = struct.unpack_from('<I', serialized)
        self.profile_root = profile_root

    def attach_profile(self, loaded, rows):
        vm = self.vm
        root = self.profile_root
        branch_vector, range_vector = profile_vectors(self.serialized, root)
        start, end = self.bounds
        modeled = attach_section(BRANCH.iter_unpack(branch_vector), RANGE.iter_unpack(range_vector), (loaded,), 0, loaded + start, end - start)
        buffer = self.reserve(len(self.serialized))
        vm.mem_write(buffer, self.serialized)
        bases, loader, section, output = (self.reserve(size) for size in (8, 0x40, 0x38, 0x58))
        self.put(bases, 'Q', loaded)
        self.put(loader + 8, '4Q', bases, bases + 8, bases + 8, 0)
        self.put(loader + 0x28, 'Q', buffer + root)
        self.put(section + 0x20, '2Q', loaded + start, end - start)
        for offset in (0x20, 0x30):
            self.tree(output + offset, 0x80)
        stack = self.reserve(0x3000) + 0x1800
        frame = stack + 0x80
        for displacement, value in ((0x880, loader), (0x878, loader + 8), (0x888, section), (0x898, 1),
                                    (0x788, output + 0x10), (0x7c0, output + 0x30), (0x8a0, output)):
            self.put(frame + displacement, 'Q', value)
        self.put(frame + 0x85c, 'I', 0)
        saved = vm.context_save()
        try:
            for r, val in ((reg.UC_X86_REG_RSP, stack), (reg.UC_X86_REG_RBP, frame), (reg.UC_X86_REG_XMM6, 0)):
                vm.reg_write(r, val)
            self.run(READ_RECORDS, NEXT_SECTION)
        finally:
            vm.context_restore(saved)
        self.profile = output + 0x10
        self.put(FRAME + 0x2a8, 'Q', self.profile)
        actual = tuple(RecordAttachmentProbe.read_tree(self, self.profile + off) for off in (0x10, 0x20))
        assert actual == modeled[:2]
        self.vector = self.get(self.profile + 0x30, '3Q')
        begin, last, limit = self.vector
        assert begin <= last <= limit and last - begin == 24 * len(modeled[2])
        assert list(struct.iter_unpack('<3Q', vm.mem_read(begin, last - begin))) == modeled[2]
        decoded = {(a - loaded, b - loaded): count for a, targets in actual[0].items() for b, (count, _) in targets.items()}
        assert decoded == rows

    def attach_ranges(self, profile, loaded, ranges):
        assert profile == self.profile and self.get(profile + 0x30, '3Q') == self.vector
        first, last, _ = self.vector
        assert bytes(self.vm.mem_read(first, last - first)) == b''.join(struct.pack('<3Q', loaded+a, loaded+b, n) for a, b, n in ranges)

        def at_expansion(vm, pc, size, data):
            shared, = self.get(FRAME + 0xbf8, 'Q')
            live, = self.get(shared, 'Q')
            assert live == profile and self.get(live + 0x30, '3Q') == self.vector
            self.expansion_profiles.append(live)
        start = self.base + EXPAND
        self.vm.hook_add(UC_HOOK_CODE, at_expansion, begin=start, end=start)

        def read_range(vm, access, addr, size, value, data):
            assert first <= addr and addr + size <= last
            self.read_rows.update(range((addr - first) // 24, (addr + size - 1 - first) // 24 + 1))
            self.reader_sites.add(vm.reg_read(reg.UC_X86_REG_RIP) - self.base)
        self.vm.hook_add(UC_HOOK_MEM_READ, read_range, begin=first, end=last - 1)


def check_case(image, bounds, base, inputs, verified, *, probe=None):
    e, raw, extents, branches, intervals, visits, steps = inputs
    if probe is None:
        probe = SerializedProfileFilter(image, encode_vectors(branches, intervals), bounds)
    serialized = probe.serialized
    result = import_profile(image, raw, base, extents, branches, intervals, visits, steps, save_graph=True, probe=probe)
    assert normalized(result) == verified and probe.expansion_profiles == [probe.profile]
    assert probe.read_rows == set(range(len(intervals)))
    return dict(eighths=e, base=base, serialized_bytes=len(serialized), serialized_sha256=hashlib.sha256(serialized).hexdigest(),
                branch_rows=len(branches), range_rows=len(intervals), rows_read_during_compilation=len(probe.read_rows),
                range_read_rvas=sorted(probe.reader_sites), graph_sha256=checksum(verified['functions']),
                retained=verified['retained'], blocks=verified['blocks'], edges=verified['edges'])


def compare(image):
    reference = (EVIDENCE / 'retained-profile-coverage.json').read_bytes()
    covered = json.loads(reference)
    previous = json.loads((EVIDENCE / 'retained-covered-layouts.json').read_bytes())
    assert previous['profile_sha256'] == hashlib.sha256(reference).hexdigest() and covered['sha256'] == previous['sha256'] == REFERENCE_SHA256
    cases = []
    for inputs, witness in zip(complete_inputs(image, covered), covered['cases'], strict=True):
        assert inputs[0] == witness['eighths']
        cases.append(check_case(image, covered['source_span'], covered['base'], inputs, witness['variants']['with_incoming']))
    return dict(sha256=REFERENCE_SHA256, profile_coverage_sha256=hashlib.sha256(reference).hexdigest(), cases=cases,
                scope=['Measured branch and fallthrough counts serialized as single-module BTF0 vectors with one row per address pair and zero miss words',
                       'Intel builds both address trees and the interval vector. The compiler consumes those native allocations in the same CPU and heap',
                       'Every retained block and successor is compared with the compiler inputs that produced the linked code at checkpoint 620',
                       'The fixture supplies the selected module base and section bounds to the packaged reader'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    raw = args.dll.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    image = pefile.PE(data=raw, fast_load=True)
    image.parse_data_directories(directories=[1])
    args.out.write_text(json.dumps(compare(image), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
