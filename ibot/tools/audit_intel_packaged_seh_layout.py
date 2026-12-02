"""Run Intel's SEH writer on every entry-preserving ordering of the packaged C scope intervals."""

import argparse
from collections import Counter
import hashlib
from itertools import permutations
import json
import math
from pathlib import Path
import struct

import capstone
import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import x86_const as x86

from ibot.reference.seh_dispatch import dispatch_scopes
from ibot.reference.seh_scopes import PartialScopeOverlap, PlacedBlock, Scope, place_seh_scopes
from .audit_intel_guarded_seh_dispatch import CLEANUP_CALL, FRAME, MEMORY, PERSONALITY, RECORD, STOP, Personality
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_seh_image_metadata import EXACT_FILTER, LOCAL_FILTER, OUTPUT_VECTOR, PERSONALITY as SOURCE_PERSONALITY, SEHImageProbe


CPP_WRAPPER, GS_WRAPPER = 0x171a724, 0x1722f28
PACKAGED_FILTER, PACKAGED_CLEANUP = 0x172e443, 0x172e46b
THREAD = MEMORY + 0x8000


class NativeNestingAssertion(Exception):
    pass


class PackagedWriter(SEHImageProbe):
    def __init__(self, image):
        super().__init__(image)
        self.image_base = image.OPTIONAL_HEADER.ImageBase
        assert b'SEH ranges must be cleanly nested or disjoint' in image.get_string_at_rva(0x1ed9b32)
        self.machine.hook_add(UC_HOOK_CODE, self.nesting_assertion, begin=0x12169a, end=0x12169a)

    def nesting_assertion(self, vm, pc, size, data):
        first = vm.reg_read(x86.UC_X86_REG_R14) + vm.reg_read(x86.UC_X86_REG_R13)
        spans = [tuple(self.read(s + 0x18, 'Q')[0] - self.image_base for s in self.read(first + off, '2Q'))
                 for off in (0, 32)]
        begin, last = self.read(OUTPUT_VECTOR, '2Q')
        raise NativeNestingAssertion(*spans, last - begin)


class PackagedFilter(Personality):
    def __init__(self, image):
        super().__init__(image)
        self.table = (image.OPTIONAL_HEADER.SizeOfImage + 4095) & -4096
        self.vm.mem_map(self.base + self.table, 4096)
        self.pause_cleanup, self.writes, self.last_error = False, 0, 17
        self.services = Counter()
        imports = {i.name.decode(): i.address for d in image.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name}
        names = ('GetLastError', 'SetLastError', 'LoadLibraryExW', 'GetProcAddress', 'FlsGetValue')
        self.addresses = {name: MEMORY + 0x7000 + 16 * i for i, name in enumerate(names)}
        for name, address in self.addresses.items():
            self.vm.mem_write(address, b'\xc3')
            self.vm.hook_add(UC_HOOK_CODE, self.windows_service, user_data=name, begin=address, end=address)
            if name != 'FlsGetValue':
                self.put(imports[name], 'Q', address)
        # An initialized FLS slot and an existing per-thread CRT object supply the Windows runtime state.
        self.put(self.base + 0x21ec5a0, 'I', 7)
        self.put(FRAME + 0xc8, 'I', 37)
        self.put(FRAME + 0xd8, 'Q', RECORD)
        self.vm.hook_add(UC_HOOK_MEM_WRITE, self.thread_write, begin=THREAD + 0x78, end=THREAD + 0x7b)

    def windows_service(self, vm, pc, size, name):
        rcx = vm.reg_read(x86.UC_X86_REG_RCX)
        if name == 'GetLastError':
            value = self.last_error
        elif name == 'SetLastError':
            self.last_error, value = rcx, 0
        elif name == 'LoadLibraryExW':
            module = bytes(vm.mem_read(rcx, 80)).decode('utf-16-le').split('\0', 1)[0]
            assert module == 'api-ms-win-core-fibers-l1-1-1'
            value = MEMORY + 0x9000
        elif name == 'GetProcAddress':
            assert rcx == MEMORY + 0x9000 and bytes(vm.mem_read(vm.reg_read(x86.UC_X86_REG_RDX), 12)) == b'FlsGetValue\0'
            value = self.addresses['FlsGetValue']
        else:
            assert name == 'FlsGetValue' and rcx == 7
            value = THREAD
        self.services[name] += 1
        vm.reg_write(x86.UC_X86_REG_RAX, value)

    def thread_write(self, vm, access, address, size, value, data):
        assert address == THREAD + 0x78 and size == 4 and value == 37
        self.writes += 1

    def observe(self, vm, pc, size, data):
        super().observe(vm, pc, size, data)
        if self.pause_cleanup and pc == self.base + CLEANUP_CALL:
            vm.emu_stop()

    def first_cleanup(self, rows, table, pc, target):
        self.pause_cleanup = True
        try:
            self.enter(self.base, table, pc, 0x22, target, 0, 0, 0xe0000001)
        finally:
            self.pause_cleanup = False
        assert not self.landing
        assert self.vm.reg_read(x86.UC_X86_REG_RIP) == (self.base + CLEANUP_CALL if self.calls else STOP)
        expected = dispatch_scopes(rows, pc, flags=0x22, target=target, start_index=0, filter_results={})
        assert tuple(self.calls) == expected.calls[:1]
        return self.calls[0][2] if self.calls else None

    def filter_calls(self, rows, table, pc):
        before = self.writes
        result = self.check(rows, self.base, table, pc)
        assert result.disposition == 'continue_search' and all(action == PACKAGED_FILTER for _, _, action in result.calls)
        assert self.writes - before == len(result.calls) and self.last_error == 17
        return len(result.calls)


def records(image):
    mapped = image.get_memory_mapped_image()
    for site in (0x171a734, 0x1722f8d):
        assert mapped[site] == 0xe8 and site + 5 + struct.unpack_from('<i', mapped, site + 1)[0] == PERSONALITY
    directory = image.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    for begin, end, info in struct.iter_unpack('<3I', image.get_data(directory.VirtualAddress, directory.Size)):
        flags = mapped[info] >> 3
        if not flags & 3 or flags & 4:
            continue
        after = info + 4 + 4 * ((mapped[info + 2] + 1) // 2)
        handler, count = struct.unpack_from('<2I', mapped, after)
        if handler in (PERSONALITY, CPP_WRAPPER, GS_WRAPPER):
            rows = tuple(Scope(*fields) for fields in struct.iter_unpack('<4I', mapped[after + 8:after + 8 + 16 * count]))
            yield begin, end, info, mapped[info:after], handler, after + 4, rows


def actions(rows, pc, original_landing):
    return tuple((r.action, original_landing[r.landing]) for r in rows if r.begin <= pc < r.end)


def compare_record(image, writer, runtime, decoder, record):
    begin, end, info, header, handler, table, source = record
    points = sorted({begin} | {x for r in source for x in (r.begin, r.end, r.landing) if x})
    instructions = list(decoder.disasm(image.get_data(begin, end - begin), begin))
    assert sum(i.size for i in instructions) == end - begin and set(points) <= {i.address for i in instructions}
    sizes = {a: b - a for a, b in zip(points, [*points[1:], end], strict=True)}
    assert all(v > 0 for v in sizes.values())
    # The writer replay binds compact input labels. The output uses the packaged interval lengths and symbol RVAs.
    labels = {pc: i * 4 for i, pc in enumerate(points)}
    filters = sorted({r.action for r in source if r.action != 1})
    assert len(filters) <= 2 and all(not r.landing or labels[r.landing] for r in source)
    names = dict(zip(filters, (EXACT_FILTER, LOCAL_FILTER)))
    symbols = {key: rva for rva, key in names.items()}
    symbols[SOURCE_PERSONALITY] = handler
    bound = tuple(Scope(labels[r.begin], labels[r.end], 1 if r.action == 1 else names[r.action],
                        labels[r.landing] if r.landing else 0) for r in source)
    identity = {v: v for v in (0, *points)}
    original_actions = {pc: actions(source, pc, identity) for pc in points}
    raw_input = image.get_data(info, table + 4 + 16 * len(source) - info)
    totals, examples, digest = Counter(), {}, hashlib.sha256()
    for tail in permutations(points[1:]):
        order = (begin, *tail)
        bounds, positions, undo = {}, {}, {0: 0}
        position = begin
        for pc in order:
            positions[pc] = position
            undo[position] = pc
            bounds[labels[pc]] = (position, position + sizes[pc])
            position += sizes[pc]
        assert position == end
        totals['layouts'] += 1
        try:
            hot, _, _, _, _ = writer.emit_scopes(bound, tuple(labels[pc] for pc in order), gs=handler == GS_WRAPPER, mode=True,
                                                 slots=header[2], split=False, placement=(runtime.base, begin, info - 12),
                                                 bounds=bounds, header=header, symbol_rvas=symbols)
        except NativeNestingAssertion as diagnostic:
            previous, current, size_at_diagnostic = diagnostic.args
            assert size_at_diagnostic == 0
            fragments = (tuple(PlacedBlock(pc, *bounds[labels[pc]]) for pc in order),)
            try:
                place_seh_scopes(source, points, fragments, {r.action: r.action for r in source})
            except PartialScopeOverlap as expected:
                assert (expected.previous, expected.current) == (previous, current)
            else:
                raise AssertionError('The portable writer accepted the two reported ranges')
            totals['layouts_at_nesting_assertion'] += 1
            examples.setdefault('partial_overlap', dict(order=order, previous=previous, current=current,
                                                        bytes_at_observation=size_at_diagnostic))
            digest.update(struct.pack(f'<{len(order)}I4I', *order, *previous, *current))
            continue
        data = bytes.fromhex(hot)
        assert struct.unpack_from('<3I', data) == (begin, end, info)
        assert data[12:12 + len(header) + 4] == raw_input[:len(header) + 4]
        offset = 12 + len(header) + 4
        count, = struct.unpack_from('<I', data, offset)
        body = data[offset:offset + 4 + 16 * count]
        result = tuple(Scope(*r) for r in struct.iter_unpack('<4I', body[4:]))
        placed_starts = set(undo) - {0}
        assert all(r.begin in placed_starts and r.end in placed_starts | {end} and r.landing in undo for r in result)
        digest.update(struct.pack(f'<{len(order)}I', *order) + struct.pack('<I', len(body)) + body)
        totals['emitted_layouts'] += 1
        if order == tuple(points):
            assert data[12:offset + len(body)] == raw_input
            totals['identical_source_records'] += 1
        different = [pc for pc in points if actions(result, positions[pc], undo) != original_actions[pc]]
        totals['layouts_with_changed_row_order_or_multiplicity'] += bool(different)
        totals['changed_intervals'] += len(different)
        if not different:
            continue
        assert handler == PERSONALITY and set(filters) == {PACKAGED_FILTER, PACKAGED_CLEANUP}
        runtime.vm.mem_write(runtime.base + runtime.table, body)
        repeated = target_change = False
        targets = [p for pc in points for p in sorted({pc, pc + sizes[pc] - 1})] + [end]
        target_map = {p: positions[pc] + p - pc for pc in points for p in (pc, pc + sizes[pc] - 1)} | {end: end}
        # Target-unwind equivalence also depends on membership at the destination. Include every source interval here.
        for pc in points:
            if pc in different:
                before = runtime.filter_calls(source, table, pc)
                after = runtime.filter_calls(result, runtime.table, positions[pc])
                totals['native_filter_pairs'] += 1
                totals['source_filter_calls'] += before
                totals['output_filter_calls'] += after
                if before != after:
                    assert (before, after) == (1, 2)
                    repeated = True
                    totals['repeated_filter_pairs'] += 1
                    examples.setdefault('repeated_filter', dict(source_pc=pc, placed_pc=positions[pc], order=order,
                                                                 source_calls=before, output_calls=after, output_rows=result))
            for target in targets:
                before = runtime.first_cleanup(source, table, pc, target)
                after = runtime.first_cleanup(result, runtime.table, positions[pc], target_map[target])
                totals['native_target_pairs'] += 1
                if before != after:
                    target_change = True
                    totals['target_pairs_with_changed_cleanup'] += 1
                    examples.setdefault('target_unwind', dict(source_pc=pc, source_target=target, order=order,
                                                               source_cleanup=before, output_cleanup=after, output_rows=result))
        totals['layouts_with_repeated_filter'] += repeated
        totals['layouts_with_changed_target_cleanup'] += target_change
        totals['layouts_with_observed_dispatch_difference'] += repeated or target_change
    assert totals['layouts'] == math.factorial(len(points) - 1)
    return dict(begin=begin, end=end, unwind=info, personality=handler, source_rows=source, partitions=points,
                instructions=len(instructions), layouts_sha256=digest.hexdigest(), totals=totals, examples=examples)


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference SHA-256')
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    writer, runtime = PackagedWriter(image), PackagedFilter(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cases = [compare_record(image, writer, runtime, decoder, record) for record in records(image)]
    totals = sum((c['totals'] for c in cases), Counter())
    totals.setdefault('target_pairs_with_changed_cleanup', 0)
    assert totals['source_filter_calls'] + totals['output_filter_calls'] == runtime.writes == runtime.services['FlsGetValue']
    return dict(sha256=REFERENCE_SHA256, runtime_function_records=len(cases), source_scope_rows=sum(len(c['source_rows']) for c in cases),
                source_instructions=sum(c['instructions'] for c in cases), source_bytes=sum(c['end'] - c['begin'] for c in cases),
                totals=totals, original_filter_thread_writes=runtime.writes, windows_test_services=runtime.services, cases=cases,
                scope=['C scope rows for the direct C personality and two verified delegates in the pinned DLL',
                       'every entry-preserving order of the ranges bounded by scope endpoints and landing targets',
                       'original C handler and declining packaged filter on the affected layouts with modeled Windows thread services',
                       'target unwinds observed at the first cleanup call or normal return'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + '\n')
