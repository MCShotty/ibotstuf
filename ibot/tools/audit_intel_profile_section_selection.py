"""Replay Intel's loaded PE section selection and the outer per-section branch-profile reader."""

import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.profile_records import BRANCH, RANGE, attach_sections, profile_sections, profile_vectors
from .audit_intel_leaf_decode_windows import DecodeWindowProbe
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_native_decode import RETURN
from .audit_package_profile_records import READ_RECORDS, RecordAttachmentProbe, reader_fixture


ENUMERATE, SELECT, BUILD_PROFILE, DONE = 0x102260, 0x104e90, 0xa2e7c, 0xa3841
RANGES = dict(read_mapped_headers=(0x10240a, 0x10249a), read_section_fields=(0x10250d, 0x10252e),
              select_profile_sections=(SELECT, 0x104f0d), visit_sections=(0xa2f90, READ_RECORDS))
CODE, EXECUTE, READ, WRITE = 0x20, 0x20000000, 0x40000000, 0x80000000


class SectionProfileProbe(DecodeWindowProbe):
    def __init__(self, image):
        super().__init__(image)
        self.os_calls, self.locked = [], set()
        for index, (slot, callback) in enumerate(((0x1fc9fb0, self.process), (0x1fca220, self.module_info))):
            stub = RETURN + 0x180 + 8 * index
            self.put(self.base + slot, 'Q', stub)
            self.vm.mem_write(stub, b'\xc3')
            self.vm.hook_add(UC_HOOK_CODE, callback, begin=stub, end=stub)
        for rva, acquire in ((0x3b63a0, True), (0x3b63cc, False)):
            address = self.base + rva
            self.vm.mem_write(address, b'\xc3')
            self.vm.hook_add(UC_HOOK_CODE, self.mutex, user_data=acquire, begin=address, end=address)

    def process(self, vm, pc, size, data):
        self.os_calls.append('process')
        vm.reg_write(reg.UC_X86_REG_RAX, 0xffffffffffffffff)

    def module_info(self, vm, pc, size, data):
        assert vm.reg_read(reg.UC_X86_REG_RCX) == 0xffffffffffffffff
        assert vm.reg_read(reg.UC_X86_REG_RDX) == self.loaded and vm.reg_read(reg.UC_X86_REG_R9) == 24
        self.put(vm.reg_read(reg.UC_X86_REG_R8), 'QI4xQ', self.loaded, self.image_size, self.entry)
        self.os_calls.append('module_info')
        vm.reg_write(reg.UC_X86_REG_RAX, 1)

    def mutex(self, vm, pc, size, acquire):
        address = vm.reg_read(reg.UC_X86_REG_RCX)
        if acquire:
            assert address not in self.locked
            self.locked.add(address)
        else:
            self.locked.remove(address)
        vm.reg_write(reg.UC_X86_REG_RAX, 0)

    def sections(self, image, headers, loaded):
        self.loaded, self.image_size = loaded, image.OPTIONAL_HEADER.SizeOfImage
        self.entry = loaded + image.OPTIONAL_HEADER.AddressOfEntryPoint
        self.os_calls.clear()
        self.vm.mem_write(loaded, headers)
        reader, output = self.reserve(0xb0), self.reserve(24)
        name = b'profile.dll'
        self.put(reader + 8, '16s2Q', name, len(name), 15)
        success = self.call(ENUMERATE, reader, loaded)
        assert success & 0xff
        assert self.os_calls == ['process', 'module_info']
        self.call(SELECT, reader, output)
        all_sections, selected = [], []
        for dest, obj in ((all_sections, reader + 0x48), (selected, output)):
            first, last, limit = self.get(obj, '3Q')
            assert first <= last <= limit and (last - first) % 0x38 == 0
            for pos in range(first, last, 0x38):
                start, length, flags = self.get(pos + 0x20, '2QI')
                dest.append((start, length, flags))
        assert all_sections == [(loaded + s.VirtualAddress, s.Misc_VirtualSize, s.Characteristics) for s in image.sections]
        assert [(a, n) for a, n, _ in selected] == list(profile_sections(image, loaded))
        return output, selected

    def read_sections(self, vector, serialized, root, bases, selected, section_index=0):
        buffer = self.reserve(len(serialized))
        self.vm.mem_write(buffer, serialized)
        loader, modules, control = self.reserve(0x40), self.reserve(8 * len(bases)), self.reserve(0xb0)
        self.put(modules, f'{len(bases)}Q', *bases)
        self.put(loader + 8, '4Q', modules, modules + 8 * len(bases), modules + 8 * len(bases), 0)
        self.put(loader + 0x28, 'Q', buffer + root)
        stack = self.reserve(0x3000) + 0x1800
        frame = stack + 0x80
        self.put(frame + 0x6d8, '3Q', *self.get(vector, '3Q'))
        self.put(frame + 0x748, 'Q', control)
        self.put(frame + 0x878, '2Q', loader + 8, loader)
        self.put(frame + 0x85c, 'I', section_index)
        visited = []

        def enter(vm, site, size, data):
            section, = self.get(frame + 0x888, 'Q')
            visited.append(self.get(section + 0x20, '2QI'))

        site = self.base + READ_RECORDS
        hook = self.vm.hook_add(UC_HOOK_CODE, enter, begin=site, end=site)
        saved = self.vm.context_save()
        try:
            for register, value in ((reg.UC_X86_REG_RBP, frame), (reg.UC_X86_REG_RSP, stack), (reg.UC_X86_REG_XMM6, 0),
                                    (reg.UC_X86_REG_RSI, modules), (reg.UC_X86_REG_RDI, modules + 8 * len(bases))):
                self.vm.reg_write(register, value)
            self.run(BUILD_PROFILE, DONE)
        finally:
            self.vm.context_restore(saved)
            self.vm.hook_del(hook)
        assert visited == selected and not self.locked
        profile, = self.get(frame + 0x788, 'Q')
        outgoing, incoming = (RecordAttachmentProbe.read_tree(self, profile + off) for off in (0x10, 0x20))
        first, last, limit = self.get(profile + 0x30, '3Q')
        assert first <= last <= limit and (last - first) % 24 == 0
        ranges = list(struct.iter_unpack('<3Q', self.vm.mem_read(first, last - first))) if last != first else []
        branch_rows, range_rows = profile_vectors(serialized, root)
        expected = attach_sections(BRANCH.iter_unpack(branch_rows), RANGE.iter_unpack(range_rows), bases, section_index,
                                   [(a, n) for a, n, _ in selected])
        assert (outgoing, incoming, ranges) == expected
        return profile, outgoing, incoming, ranges


def controls(image, raw, probe, loaded):
    by_name = {s.Name.rstrip(b'\0'): s for s in image.sections}
    main, small, other = (by_name[name] for name in (b'.text', b'data', b'text'))
    rdata = by_name[b'.rdata']
    cases = (
        ('same_section', main.VirtualAddress, main.VirtualAddress + 1, 1),
        ('two_selected', main.VirtualAddress + 1, small.VirtualAddress, 2),
        ('two_selected_reverse', other.VirtualAddress, main.VirtualAddress + 2, 2),
        ('one_selected', rdata.VirtualAddress, small.VirtualAddress + 1, 1),
        ('both_excluded', rdata.VirtualAddress + 1, rdata.VirtualAddress + 2, 0),
        ('last_virtual_byte', small.VirtualAddress + small.Misc_VirtualSize - 1, rdata.VirtualAddress + 3, 1),
        ('first_padding_byte', small.VirtualAddress + small.Misc_VirtualSize, rdata.VirtualAddress + 4, 0),
    )
    branch = b''.join(BRANCH.pack(0, 0, a, b, 11, 3) for _, a, b, _ in cases)
    interval = b''.join(RANGE.pack(0, 0, a, b, 7) for _, a, b, _ in cases)
    data, root = reader_fixture(branch, interval)
    headers = raw[:image.OPTIONAL_HEADER.SizeOfHeaders]
    vector, selected = probe.sections(image, headers, loaded)
    _, outgoing, incoming, ranges = probe.read_sections(vector, bytes(data), root, (loaded,), selected)
    details = []
    for name, a, b, times in cases:
        expected = (11 * times, 3 * times) if times else (0, 0)
        assert outgoing.get(loaded + a, {}).get(loaded + b, (0, 0)) == expected
        assert incoming.get(loaded + b, {}).get(loaded + a, (0, 0)) == expected
        copies = ranges.count((loaded + a, loaded + b, 7))
        assert copies == times
        details.append(dict(case=name, source_rva=a, target_rva=b, count=expected[0], misses=expected[1], interval_copies=copies))
    return details, [dict(rva=a - loaded, virtual_size=n, flags=f) for a, n, f in selected]


def compare(path, image, raw):
    ins, spans = observe_instruction_ranges(path, image, RANGES)
    assert ins[0x104ece].op_str == 'ebx, 0xa0000020' and ins[0x104eee].op_str == 'eax, 0x20000020'
    assert ins[0x102517].op_str == 'eax, dword ptr [rbx + 8]'
    probe = SectionProfileProbe(image)
    headers = raw[:image.OPTIONAL_HEADER.SizeOfHeaders]
    snapshots = []
    for loaded in BASES:
        snapshots.append(controls(image, raw, probe, loaded))
    assert snapshots[0] == snapshots[1]
    checks = []
    flag_offset = image.sections[0].get_field_absolute_offset('Characteristics')
    for code, execute, read, write in product((0, CODE), (0, EXECUTE), (0, READ), (0, WRITE)):
        flags = code | execute | read | write
        variant = bytearray(headers)
        struct.pack_into('<I', variant, flag_offset, flags)
        altered = pefile.PE(data=bytes(variant), fast_load=True)
        _, selected = probe.sections(altered, bytes(variant), BASES[0])
        admitted = any(start == BASES[0] + image.sections[0].VirtualAddress for start, _, _ in selected)
        assert admitted == bool(code and execute and not write)
        checks.append(dict(flags=flags, first_section_selected=admitted))
    details, selected = snapshots[0]
    names = {s.VirtualAddress: s.Name.rstrip(b'\0').decode() for s in image.sections}
    for section in selected:
        section['name'] = names[section['rva']]
    return dict(sha256=REFERENCE_SHA256, spans=spans, placements=BASES, section_count=len(image.sections), selected=selected,
                flag_controls=checks, record_controls=details,
                scope=['Original mapped AMD64 PE headers, section enumerator, selector, outer section loop, allocation and record readers',
                       'Controls use modeled branch and interval endpoints to isolate section membership, multiplicity and boundaries',
                       'The emulator supplies loaded-module information, an uncontended mutex and heap services'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    raw = args.dll.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel translator')
    image = pefile.PE(data=raw, fast_load=True)
    image.parse_data_directories(directories=[1])
    args.out.write_text(json.dumps(compare(args.dll, image, raw), indent=2) + '\n')


if __name__ == '__main__':
    main()
