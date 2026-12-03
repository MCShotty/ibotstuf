"""Run Intel's exception reader and source metadata index on the five retained solver modules."""

import argparse
from bisect import bisect_left
import gc
import hashlib
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x86

from ibot.reference.windows_unwind import unwind_codes
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_pe_function_discovery import FunctionDiscoveryProbe
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_x86_native_decode import STACK, TLS


SCAN, DONE = 0x187D86, 0x188AC1
READ, VALIDATE, ACCEPTED, NEXT = 0x187EAE, 0xF0554, 0xF0556, 0xF0858
MESSAGE, THROW, SET_TRANSLATOR = 0x433D0, 0x16ECF48, 0x16EE920
RANGES = {
    'lookup_retained_start_and_read_full_metadata': (0x187DDC, READ),
    'validate_candidate': (0xF0531, ACCEPTED),
    'exception_continuations': (0xF1160, 0xF11D4),
    'store_unique_reader_kind': (0xF093D, 0xF096E),
    'store_primary_unwind_pointer': (0xF0D6C, 0xF0D8C),
    'index_lifted_object_at_start': (0x1887F2, 0x188837),
}
U32X3 = struct.Struct('<3I')


def read_row(image, row):
    begin, end, rva = row
    header = image.get_data(rva, 4)
    size = 4 + 2 * ((header[2] + 1) & ~1)
    raw = image.get_data(rva, size)
    flags = header[0] >> 3
    result = dict(begin=begin, end=end, unwind=rva, header=raw.hex(), prologue=header[1],
                  flags=flags, codes=[op._asdict() for op in unwind_codes(raw)])
    if flags == 4:
        result['parent'] = list(U32X3.unpack(image.get_data(rva + size, 12)))
    elif flags & 3:
        result['handler'] = image.get_dword_at_rva(rva + size)
        result['language_data'] = rva + size + 4
    return result


def source_records(image, rows, extents):
    starts = [row[0] for row in rows]
    sources = {}
    for start, end in extents.items():
        first, last = bisect_left(starts, start), bisect_left(starts, end)
        assert first == 0 or rows[first - 1][1] <= start
        group = rows[first:last]
        records = [read_row(image, row) for row in group]
        if group:
            assert group[0][0] == start and group[-1][1] == end and records[0]['flags'] in (0, 3)
            for i, record in enumerate(records[1:], 1):
                assert group[i - 1][1] == record['begin']
                assert tuple(record['parent']) in group[:i]
        sources[start] = records
    return sources


class Intake(FunctionDiscoveryProbe):
    def __init__(self, image, loaded, mapped, rows, retained, sources, *, source_image=None):
        super().__init__(image)
        self.image, self.loaded, self.sources = image, loaded, sources
        self.source_image = image if source_image is None else source_image
        self.frame = STACK + 0xD000
        source_size = self.source_image.OPTIONAL_HEADER.SizeOfImage
        if source_size > 0x4000:
            self.vm.mem_map(loaded + 0x4000, source_size - 0x4000)
        self.vm.mem_write(loaded, mapped)
        self.tracker = self.reserve(0x100)
        directory = self.source_image.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        self.put(self.tracker + 0x88, '4Q', loaded, loaded + directory.VirtualAddress, directory.Size, source_size)
        head = self.reserve(0x38)
        put_address_tree(self, head, (), stride=0x38)
        self.put(self.tracker, '2Q', head, 0)
        self.seed_unwind_addresses(rows)
        head, buckets = self.reserve(0x28), self.reserve(128)
        self.put(head, '2Q', head, head)
        self.put(buckets, '16Q', *([head] * 16))
        self.put(self.tracker + 0xa8, 'f4x7Q', 1., head, 0, buckets, buckets + 128, buckets + 128, 7, 8)

        entries = [(loaded + r, 0) for r in retained]
        tree = self.reserve(0x38 * (len(entries) + 1))
        put_address_tree(self, tree, entries, stride=0x38)
        self.put(self.frame + 0xc0, '2Q', tree, len(entries))
        self.put(self.frame + 0x1d8, 'Q', self.tracker)
        options, diagnostics = self.reserve(0x390), self.reserve(0x38)
        self.put(self.base + OPTIONS_GLOBAL, 'Q', options)
        self.put(options + 0x350, 'Q', diagnostics)
        self.put(TLS + 0x58, 'Q', TLS + 0x300)
        self.put(TLS + 0x300, 'Q', TLS + 0x400)

        self.call(0xE74A0)
        first, last, _ = self.get(self.base + 0x2254378, '3Q')
        self.registry = [self.get(ptr + 8, 'I')[0] for ptr in self.get(first, f'{(last-first)//8}Q')]
        assert self.registry == [2, 1, 4, 3]
        self.aggregates, self.objects, self.child_allocations = {}, {}, []
        self.trials, self.translator = [], 0
        for rva, callback in ((READ, self.observe_root), (VALIDATE, self.try_reader), (ACCEPTED, self.accept),
                              (MESSAGE, self.construct_error), (THROW, self.catch_error),
                              (SET_TRANSLATOR, self.exchange_translator)):
            self.vm.hook_add(UC_HOOK_CODE, callback, begin=self.base + rva, end=self.base + rva)

    def seed_unwind_addresses(self, rows):
        # Preserve complete set membership. One list bucket suffices for these read-only probes.
        keys = sorted({self.loaded + rva for _, _, rva in rows})
        nodes = 0x7800000
        buf = bytearray(24 * (len(keys) + 1))
        for i, key in enumerate([0, *keys]):
            following = nodes + 24 * ((i + 1) % (len(keys) + 1))
            previous = nodes + 24 * ((i - 1) % (len(keys) + 1))
            struct.pack_into('<3Q', buf, i * 24, following, previous, key)
        self.vm.mem_map(nodes, (len(buf) + 4095) & ~4095)
        self.vm.mem_write(nodes, bytes(buf))
        bucket = self.reserve(16)
        self.put(bucket, '2Q', nodes + 24, nodes + len(keys) * 24)
        self.put(self.tracker + 0x18, '7Q', nodes, len(keys), bucket, bucket + 16, bucket + 16, 0, 1)

    def runtime_return(self, vm, value):
        sp = vm.reg_read(x86.UC_X86_REG_RSP)
        pc, = self.get(sp, 'Q')
        vm.reg_write(x86.UC_X86_REG_RSP, sp + 8)
        vm.reg_write(x86.UC_X86_REG_RAX, value)
        vm.reg_write(x86.UC_X86_REG_RIP, pc)

    def exchange_translator(self, vm, pc, size, data):
        prior, self.translator = self.translator, vm.reg_read(x86.UC_X86_REG_RCX)
        self.runtime_return(vm, prior)

    def try_reader(self, vm, pc, size, data):
        self.saved = vm.context_save()
        reader = vm.reg_read(x86.UC_X86_REG_RCX)
        self.trials.append(dict(kind=self.get(reader + 8, 'I')[0]))

    def construct_error(self, vm, pc, size, data):
        self.trials[-1]['reason'] = self.image.get_string_at_rva(vm.reg_read(x86.UC_X86_REG_RDX) - self.base).decode()
        self.runtime_return(vm, vm.reg_read(x86.UC_X86_REG_RCX))

    def catch_error(self, vm, pc, size, data):
        # Both catch funclets return NEXT. Resume the reader's calling context after a real validation throw.
        assert self.translator == self.base + 0xe70d0 and self.trials[-1]['reason']
        self.trials[-1]['accepted'] = False
        vm.context_restore(self.saved)
        vm.reg_write(x86.UC_X86_REG_RIP, self.base + NEXT)

    def accept(self, vm, pc, size, data):
        self.trials[-1]['accepted'] = True

    def observe_root(self, vm, pc, size, data):
        row = self.frame + 0xc08
        begin, end, raw, language, key, _, obj, _, first, last, _ = self.get(row, '11Q')
        rva = begin - self.loaded
        records = self.sources[rva]
        root = records[0]
        assert (end - self.loaded, raw - self.loaded) == (records[-1]['end'], root['unwind'])
        handler, kind = self.get(key, 'QI')
        assert self.get(obj + 8, 'I')[0] == kind and self.get(obj + 0x10, 'Q') == (raw,)
        children = []
        for child in range(first, last, 0x58):
            values = self.get(child, '11Q')
            children.append(tuple(val - self.loaded for val in values[:3]))
            assert not any(values[3:])
        assert children == [(r['begin'], r['end'], r['unwind']) for r in records[1:]]
        if first:
            self.child_allocations.append(first)
        if kind:
            assert kind == 4 and handler == self.loaded + root['handler']
            assert language == self.loaded + root['language_data']
            words = self.get(obj + 0x18, '3I')
            assert words == U32X3.unpack(self.source_image.get_data(root['language_data'], 12))
            assert [(t['kind'], t['accepted']) for t in self.trials] == [(2, False), (1, False), (4, True)]
        else:
            assert root['flags'] == 0 and not self.trials
        self.aggregates[rva] = dict(end=end - self.loaded, primary_unwind=raw - self.loaded,
                                    kind=kind, child_starts=[c[0] for c in children])
        if kind:
            self.aggregates[rva].update(handler=handler - self.loaded, language_words=list(words), trials=self.trials)
        self.trials = []
        self.objects[rva] = obj

    def run(self):
        self.vm.reg_write(x86.UC_X86_REG_RBP, self.frame)
        self.vm.reg_write(x86.UC_X86_REG_RSP, STACK + 0x10000)
        self.vm.emu_start(self.base + SCAN, self.base + DONE, count=100_000_000)
        assert self.vm.reg_read(x86.UC_X86_REG_RIP) == self.base + DONE
        assert self.translator == 0 and not self.trials
        indexed = {k - self.loaded: v for k, v in self.read_index(self.tracker)}
        assert indexed == self.objects and not set(self.child_allocations) & self.allocations
        for rva, ptr in indexed.items():
            assert self.get(ptr + 0x10, 'Q') == (self.loaded + self.aggregates[rva]['primary_unwind'],)
        return self.aggregates


def compare(path, image):
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(code[0xf117c], 1) == rip_target(code[0xf11bc], 1) == NEXT
    assert code[0x187e9c].op_str == 'r8d, 0xffff' and code[0x187ea9].op_str == '0xf0010'
    prior = json.loads((EVIDENCE / 'retained-linked-sections.json').read_bytes())
    source = json.loads((EVIDENCE / 'retained-module-inlining.json').read_bytes())
    assert source['sha256'] == prior['sha256'] == REFERENCE_SHA256
    extents = {int(k): v['end_rva'] for k, v in source['source'].items()}
    d = image.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    rows = list(U32X3.iter_unpack(image.get_data(d.VirtualAddress, d.Size)))
    sources = source_records(image, rows, extents)
    mapped = image.get_memory_mapped_image()
    observed, cases = {}, []
    registry = None
    for case in prior['cases']:
        retained = case['function_order']
        expected = {r for r in retained if sources[r]}
        for loaded in BASES:
            probe = Intake(image, loaded, mapped, rows, retained, sources)
            result = probe.run()
            registry = probe.registry
            assert set(result) == expected
            for r, record in result.items():
                assert observed.setdefault(r, record) == record
            del probe
            gc.collect()
        cases.append(dict(eighths=case['eighths'], retained=retained, indexed=sorted(expected),
                          without_source_row=sorted(set(retained) - expected)))
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, directory_rows=len(rows), source_bases=BASES,
                registry_order=registry, sources=sources, indexed_objects=observed, cases=cases,
                scope=['Full packaged exception directory traversed for each retained set and source base',
                       'Native candidate validation, source object construction, address indexing and release of child vectors',
                       'The emulator supplies CRT error strings, exception transfer to the verified catch continuation, and translator TLS',
                       'The supplied retained function starts come from the profile pipeline; translated unwind output is separate'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference DLL')
    result = compare(args.dll, pefile.PE(data=data, fast_load=True))
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
