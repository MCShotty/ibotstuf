"""Compare original AMD64 C handler decisions on source scopes and Intel's reordered PE scope tables."""

import argparse
import base64
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import zlib

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
from unicorn import x86_const as x86

from ibot.reference.seh_dispatch import ScopeDispatch, dispatch_scopes
from ibot.reference.seh_scopes import Scope
from .audit_intel_guarded_seh_scopes import EXACT_FILTER, FRAMES, LOCAL_FILTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .check_guarded_seh_unwind import compose
from .check_prefetch_unwind import BASES


TABLES = FRAMES.with_name('guarded-seh-scopes.json')
PERSONALITY, FILTER_CALL, CLEANUP_CALL, UNWIND_CALL = 0x16ed140, 0x16ed1dd, 0x16ed323, 0x16ed25c
CODE_FILTER = 0x172ddde
MEMORY = 0x40000000
STOP, RECORD, CONTEXT, FRAME, DISPATCH, HISTORY, STACK = (MEMORY + n for n in (0, 0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x10008))
SOURCE_ENTRY, SOURCE_TABLE = 0x20000, 0x60000


class Personality:
    def __init__(self, image):
        self.base = image.OPTIONAL_HEADER.ImageBase
        self.vm = vm = Uc(UC_ARCH_X86, UC_MODE_64)
        vm.mem_map(self.base, image.OPTIONAL_HEADER.SizeOfImage)
        vm.mem_write(self.base, image.get_memory_mapped_image())
        vm.mem_map(MEMORY, 0x20000)
        for base in BASES:
            vm.mem_map(base, 0x100000)
        api, = (entry.address for dll in image.DIRECTORY_ENTRY_IMPORT for entry in dll.imports if entry.name == b'RtlUnwindEx')
        call = image.get_data(UNWIND_CALL, 6)
        assert call[:2] == b'\xff\x15' and self.base + UNWIND_CALL + 6 + struct.unpack_from('<i', call, 2)[0] == api
        for rva in (FILTER_CALL, CLEANUP_CALL, UNWIND_CALL):
            vm.hook_add(UC_HOOK_CODE, self.observe, begin=self.base + rva, end=self.base + rva)
        self.put(CONTEXT + 0x98, 'Q', FRAME)
        self.put(STACK, 'Q', STOP)
        self.total = 0

    def put(self, address, fmt, *values):
        self.vm.mem_write(address, struct.pack('<' + fmt, *values))

    def get(self, address, fmt):
        return struct.unpack('<' + fmt, self.vm.mem_read(address, struct.calcsize('<' + fmt)))

    def observe(self, vm, pc, size, data):
        reg = vm.reg_read
        if pc == self.base + UNWIND_CALL:
            assert reg(x86.UC_X86_REG_RCX) == FRAME and reg(x86.UC_X86_REG_R8) == RECORD
            assert reg(x86.UC_X86_REG_R9D) == self.code
            assert self.get(reg(x86.UC_X86_REG_RSP) + 0x20, '2Q') == (CONTEXT, HISTORY)
            self.landing = reg(x86.UC_X86_REG_RDX) - self.active_base
            vm.emu_stop()
            return
        index = reg(x86.UC_X86_REG_EDI)
        assert reg(x86.UC_X86_REG_RDX) == FRAME
        if pc == self.base + FILTER_CALL:
            assert self.get(reg(x86.UC_X86_REG_RCX), '2Q') == (RECORD, CONTEXT)
            self.calls.append(('filter', index, reg(x86.UC_X86_REG_RAX) - self.active_base))
        else:
            assert reg(x86.UC_X86_REG_CL) == 1 and self.get(DISPATCH + 0x48, 'I') == (index + 1,)
            self.calls.append(('cleanup', index, reg(x86.UC_X86_REG_R8) - self.active_base))

    def enter(self, base, table, pc, flags, target, start, answer, code):
        self.code, self.active_base, self.calls, self.landing = code, base, [], None
        self.put(RECORD, '2I', code, flags)
        self.put(FRAME, 'i', answer)
        self.put(DISPATCH, '9QI', base + pc, base, 0, FRAME, base + target, CONTEXT, self.base + PERSONALITY,
                 base + table, HISTORY, start)
        vm = self.vm
        for rn, value in ((x86.UC_X86_REG_RCX, RECORD), (x86.UC_X86_REG_RDX, FRAME), (x86.UC_X86_REG_R8, CONTEXT),
                          (x86.UC_X86_REG_R9, DISPATCH), (x86.UC_X86_REG_RSP, STACK)):
            vm.reg_write(rn, value)
        vm.emu_start(self.base + PERSONALITY, STOP, count=10_000)

    def check(self, rows, base, table, pc, *, flags=0, target=0, start=0, answer=0, code=0xe0000001):
        self.enter(base, table, pc, flags, target, start, answer, code)
        reg = self.vm.reg_read
        if self.landing is None:
            assert reg(x86.UC_X86_REG_RIP) == STOP
            result = {0: 'continue_execution', 1: 'continue_search'}[reg(x86.UC_X86_REG_EAX)]
        else:
            assert reg(x86.UC_X86_REG_RIP) == self.base + UNWIND_CALL
            result = 'unwind_to_landing'
        actual = ScopeDispatch(result, self.landing, self.get(DISPATCH + 0x48, 'I')[0], tuple(self.calls))
        predicted = dispatch_scopes(rows, pc, flags=flags, target=target, start_index=start,
                                    filter_results={r.action: answer for r in rows if r.landing and r.action != 1})
        assert actual == predicted, (hex(pc), flags, target, start, answer, actual, predicted)
        self.total += 1
        return actual


def packaged_controls(image, handler):
    directory = image.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    functions = image.get_data(directory.VirtualAddress, directory.Size)
    counts, witnesses = Counter(), []
    for begin, end, info in struct.iter_unpack('<3I', functions):
        version_flags, _, slots, _ = image.get_data(info, 4)
        if not (version_flags >> 3) & 3 or (version_flags >> 3) & 4:
            continue
        address = info + 4 + 4 * ((slots + 1) // 2)
        if image.get_dword_at_rva(address) != PERSONALITY:
            continue
        count = image.get_dword_at_rva(address + 4)
        rows = [Scope(*r) for r in struct.iter_unpack('<4I', image.get_data(address + 8, 16 * count))]
        counts['runtime_function_records'] += 1
        for index, row in enumerate(rows):
            kind = 'cleanup' if not row.landing else ('unconditional' if row.action == 1 else 'filter')
            counts[kind] += 1
            if row.action not in (1, CODE_FILTER):
                continue
            assert begin <= row.begin < row.end <= end and row.landing
            codes = (0xe0000001,) if row.action == 1 else (0xe0000001, 0xc0000005)
            for code in codes:
                answer = int(code == 0xc0000005)
                result = handler.check(rows, handler.base, address + 4, row.begin, start=index, answer=answer, code=code)
                assert (result.landing == row.landing) == (row.action == 1 or answer == 1)
                witnesses.append(dict(function=begin, source_pc=row.begin, exception_code=code, result=result))
    assert len(witnesses) == 9 and counts == dict(runtime_function_records=75, cleanup=59, unconditional=7, filter=25)
    return dict(counts=counts, original_handler_calls=witnesses)


def logical_result(result, landing_labels):
    return (result.disposition, landing_labels[result.landing] if result.landing is not None else None,
            tuple(name for name, _, _ in result.calls))


def compare_table(handler, raw, case, base):
    pe = compose(raw, case)
    entered = handler.total
    record = bytes.fromhex(case['record'])
    entry, end, info = struct.unpack_from('<3I', record)
    table = info + len(bytes.fromhex(case['header'])) + 4
    lookup = {LOCAL_FILTER: entry + 0x240, EXACT_FILTER: entry + 0x210, 1: 1}
    mapped = bytearray(pe.get_memory_mapped_image())
    # Both test functions were supplied with the guarded caller. The filter reads its signed result from its frame.
    assert mapped[lookup[LOCAL_FILTER]:lookup[LOCAL_FILTER] + 3] == bytes.fromhex('31c0c3')
    mapped[lookup[LOCAL_FILTER]:lookup[LOCAL_FILTER] + 3] = bytes.fromhex('8b02c3')
    handler.vm.mem_write(base, bytes(mapped))
    count, = handler.get(base + table, 'I')
    rows = tuple(Scope(*r) for r in struct.iter_unpack('<4I', bytes(handler.vm.mem_read(base + table + 4, 16 * count))))
    assert rows == tuple(Scope(*r) for r in case['rows'])
    source = [Scope(SOURCE_ENTRY + a, SOURCE_ENTRY + b, lookup[action], SOURCE_ENTRY + landing if landing else 0)
              for a, b, action, landing in case['source_scopes']]
    handler.put(base + SOURCE_TABLE, 'I', len(source))
    for i, row in enumerate(source):
        handler.put(base + SOURCE_TABLE + 4 + 16 * i, '4I', *row)
    labels = {first: label for label, first, _ in case['bounds']}
    source_labels = {SOURCE_ENTRY + v: v for v in labels.values()}
    paired, differences, effects, examples = Counter(), Counter(), Counter(), {}
    for (label, pc, _), site in zip(case['bounds'], case['sites'], strict=True):
        for flags, answer in ((0, -7), (0, 0), (0, 3), (2, 0)):
            before = handler.check(source, base, SOURCE_TABLE, SOURCE_ENTRY + label, flags=flags, answer=answer)
            after = handler.check(rows, base, table, pc, flags=flags, answer=answer)
            original, reordered = logical_result(before, source_labels), logical_result(after, labels)
            phase = 'cleanup' if flags else 'search'
            changed = original != reordered
            expected = case['shared_landing'] and ((site == 1 and flags != 0) or (site == 2 and flags == 0))
            assert changed == expected, (site, case['shared_landing'], flags, original, reordered)
            paired['changed' if changed else 'same'] += 1
            if changed:
                differences[phase] += 1
                effects['disposition_or_landing' if original[:2] != reordered[:2] else 'callbacks_only'] += 1
                if flags or answer > 0:
                    examples.setdefault(phase, dict(site=site, pc=pc, answer=answer, source=original, reordered=reordered))

    targets = sorted({end + 1} | {r.begin for r in rows} | {r.landing for r in rows if r.landing})
    points = sorted({entry - 1, end} | {p for _, a, b in case['bounds'] for p in (a, b - 1)})
    outcomes, events = Counter(), Counter()
    for pc in points:
        for answer in (-7, 0, 3):
            result = handler.check(rows, base, table, pc, answer=answer)
            outcomes[result.disposition] += 1
        for flags in (2, 4, 0x40):
            result = handler.check(rows, base, table, pc, flags=flags, target=end + 1)
            events['ordinary_unwind_cleanups'] += len(result.calls)
            if result.calls:
                resume = handler.check(rows, base, table, pc, flags=flags, target=end + 1, start=result.scope_index)
                assert not resume.calls and resume.scope_index == result.scope_index
                events['resumed_after_cleanup'] += 1
        for target in targets:
            result = handler.check(rows, base, table, pc, flags=0x22, target=target)
            events['target_unwinds'] += 1
            events['target_unwind_cleanups'] += len(result.calls)
            active = [r for r in rows if r.begin <= pc < r.end and not r.landing]
            if active and any(other.action == r.action and not other.landing and other.begin <= target < other.end
                              and not r.begin <= target < r.end for r in active for other in rows):
                assert not result.calls
                events['cleanup_suppressed_across_disjoint_ranges'] += 1
    return dict(sha256=case['file_sha256'], gs_record=case['gs'], shared_landing=case['shared_landing'], base=base,
                native_calls=handler.total - entered, source_output_pairs=paired, differences=differences, effects=effects, examples=examples,
                search_outcomes=outcomes, unwind_events=events)


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference SHA-256')
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    handler = Personality(image)
    original = packaged_controls(image, handler)
    metadata = json.loads(TABLES.read_bytes())
    assert metadata['sha256'] == REFERENCE_SHA256 and metadata['frame_receipt_sha256'] == hashlib.sha256(FRAMES.read_bytes()).hexdigest()
    images = {r['file_sha256']: r for r in json.loads(FRAMES.read_bytes())['images']}
    cases = []
    for case in metadata['cases']:
        digest = case['file_sha256']
        raw = zlib.decompress(base64.b64decode(images[digest]['pe_zlib_base64'], validate=True))
        assert hashlib.sha256(raw).hexdigest() == digest
        cases.extend(compare_table(handler, raw, case, base) for base in BASES)
    totals = {name: dict(sum((Counter(c[name]) for c in cases), Counter()))
              for name in ('source_output_pairs', 'differences', 'effects', 'search_outcomes', 'unwind_events')}
    assert handler.total == len(original['original_handler_calls']) + sum(c['native_calls'] for c in cases)
    return dict(sha256=REFERENCE_SHA256, input_tables_sha256=hashlib.sha256(TABLES.read_bytes()).hexdigest(),
                packaged=original, handler_calls=handler.total, totals=totals, cases=cases,
                scope=['C language handler in the pinned DLL, non-C++ exception records supplied in memory',
                       'ordinary C scope prefix in plain and GS records, with the supplied filter and cleanup functions',
                       'positive filters observed at the Windows RtlUnwindEx call boundary'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + '\n')
