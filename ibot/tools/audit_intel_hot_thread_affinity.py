"""Replay Intel's configured hot-thread affinity, identity binding, and mask handling."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, Uc, x86_const as x

from ibot.reference.hot_thread_affinity import (
    ConfiguredPins, choose_identity_mask, configured_pins, group_affinity_request, legacy_affinity_request, pin_is_active,
)
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_shortening import map_ranges


CONFIGURE, CONTINUE, DISABLED = 0x10B846, 0x10B9FC, 0x10BB5F
ASSIGN, ASSIGNED, FIND_OR_INSERT = 0x11491C, 0x114C00, 0x112560
LEGACY, GROUP, PIN = 0x112270, 0x112940, 0x112480
OPTIONS = 0x22502B0
AFFINITY_OPTION, IDENTITY_OPTION, DUAL_OPTION, EXCLUSIVE_OPTION = 0x2F8, 0x300, 0x308, 0x310
THREADS, IDENTITIES, IDENTITY_SIZE = 0x2251F30, 0x2251F40, 0x2251F48
PERFORMANCE, PINNED, PROCESS, SEATS, AUTOMATIC = 0x2251F68, 0x2251F78, 0x2251F80, 0x2251F94, 0x2251FA8
ISA = 0x215BE80
AFFINITY_LOCK = 0x21EF1F0
LEGACY_API, GROUP_API = 0x22533F0, 0x22533F8
THREAD_ID, OPEN, CLOSE = 0x1FCA140, 0x1FCA2A8, 0x1FC9E10
LOCK, UNLOCK, ALLOCATE = 0x3B63A0, 0x3B63CC, 0x3BA2AC
RANGES = {
    "group_cpu_sets_by_efficiency_class": (0x10B599, 0x10B5FB),
    "initialize_default_seat_limit": (0x10B808, 0x10B812),
    "configured_mask_and_seat_limit": (CONFIGURE, CONTINUE),
    "identity_mode_option": (0x114088, 0x1140A0),
    "select_or_reuse_thread_identity_mask": (ASSIGN, ASSIGNED),
    "identity_map_insert": (FIND_OR_INSERT, 0x112897),
    "legacy_thread_affinity_request": (LEGACY, 0x112448),
    "apply_active_thread_pin": (PIN, 0x112558),
    "group_thread_affinity_request": (GROUP, 0x112B87),
    "register_affinity_wrappers": (0x112BC0, 0x112C07),
    "controller_exclusive_option": (0x114E26, 0x114EE9),
}

DATA = 0x51000000
HEAD, ACTIVE_HEAD, THREAD_KEY = DATA + 0x1000, DATA + 0x6000, DATA + 0x7000
GROUP_REQUEST, PREVIOUS_GROUP = DATA + 0x7100, DATA + 0x7200
STACK, RETURN, STUBS = DATA + 0x1F008, DATA + 0x10000, DATA + 0x10100
HANDLE, OPENED_HANDLE = 0x5101, 0x5102
LEGACY_RESULT, GROUP_RESULT = 0xA00000000602, 0x234
GROUP_FIELDS = (7, 0x102, 0x304, 0x506)


def observe(path, image):
    rows, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operand, target in (
        (0x10B5F2, 0, PERFORMANCE), (0x10B808, 0, SEATS), (0x10B853, 0, PINNED),
        (0x10B97A, 0, AUTOMATIC), (0x10B9D8, 0, SEATS),
        (0x114088, 1, OPTIONS), (0x114920, 1, IDENTITIES), (0x1149E5, 1, PINNED),
        (0x11228C, 0, THREAD_ID), (0x112501, 0, OPEN), (0x11252E, 0, CLOSE),
        (0x1122E6, 1, PROCESS), (0x1129CE, 1, PROCESS), (0x1122FB, 0, LEGACY_API),
        (0x1129E7, 0, GROUP_API), (0x114EDE, 0, LEGACY_API),
        (0x112BD7, 1, LEGACY_API), (0x112BDE, 1, LEGACY), (0x112BEA, 1, GROUP_API), (0x112BF1, 1, GROUP),
    ):
        assert rip_target(rows[site], operand) == target
    for site, operand, offset in (
        (CONFIGURE, 1, AFFINITY_OPTION), (0x11408F, 1, IDENTITY_OPTION),
        (0x1149C7, 1, DUAL_OPTION), (0x1122DC, 1, EXCLUSIVE_OPTION),
        (0x1129B6, 1, EXCLUSIVE_OPTION), (0x114E2D, 1, EXCLUSIVE_OPTION),
    ):
        assert rows[site].operands[operand].mem.disp == offset
    assert rows[0x10B808].operands[1].imm == 4
    assert rows[0x10B929].operands[0].imm == DISABLED
    assert rows[0x114A6C].op_str == "qword ptr [r11 + 0x28], rdi"
    assert rows[0x114B43].operands[0].imm == rows[0x114BF4].operands[0].imm == FIND_OR_INSERT
    image.parse_data_directories(directories=[1])
    imports = {imp.address - image.OPTIONAL_HEADER.ImageBase: imp.name for dll in image.DIRECTORY_ENTRY_IMPORT
               for imp in dll.imports}
    assert tuple(imports[a] for a in (THREAD_ID, OPEN, CLOSE)) == (b"GetThreadId", b"OpenThread", b"CloseHandle")
    return dict(ranges=ranges, option_offsets=dict(PinnedThreadAffinity=AFFINITY_OPTION,
                                                   PinnedThreadIdentityMap=IDENTITY_OPTION,
                                                   PinnedThreadDualCore=DUAL_OPTION,
                                                   PinnedThreadExclusiveCores=EXCLUSIVE_OPTION))


class AffinityProbe:
    def __init__(self, image):
        self.vm = Uc(UC_ARCH_X86, UC_MODE_64)
        map_ranges(self.vm, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC)
        self.vm.mem_map(DATA, 0x20000)
        self.vm.mem_map(0x2250000, 0x4000)
        self.vm.mem_map(ISA & -4096, 4096)
        self.vm.mem_map(AFFINITY_LOCK & -4096, 4096)
        self.vm.mem_map(THREAD_ID & -4096, 4096)
        self.vm.mem_map(CLOSE & -4096, 4096)
        self.vm.mem_map(LOCK & -4096, 4096)
        self.vm.mem_map(ALLOCATE & -4096, 4096)
        self.put(OPTIONS, "Q", DATA)
        self.option_storage = {slot: DATA + 0x400 + 0x40 * i for i, slot in enumerate(
            (AFFINITY_OPTION, IDENTITY_OPTION, DUAL_OPTION, EXCLUSIVE_OPTION))}
        for slot, store in self.option_storage.items():
            self.put(DATA + slot, "Q", store)
        for index, (slot, callback) in enumerate(((THREAD_ID, self.thread_id), (OPEN, self.open_thread),
                                                  (CLOSE, self.close_handle), (LEGACY_API, self.legacy),
                                                  (GROUP_API, self.group))):
            stub = STUBS + index
            self.stub(stub, callback)
            self.put(slot, "Q", stub)
        self.stub(LOCK, self.lock)
        self.stub(UNLOCK, self.lock)
        self.stub(ALLOCATE, self.allocate)
        self.vm.hook_add(UC_HOOK_CODE, lambda vm, *_: vm.emu_stop(), begin=DISABLED, end=DISABLED)

    def get(self, address, fmt):
        return struct.unpack('<' + fmt, self.vm.mem_read(address, struct.calcsize('<' + fmt)))

    def put(self, address, fmt, *values):
        self.vm.mem_write(address, struct.pack('<' + fmt, *values))

    def stub(self, address, operation):
        self.vm.mem_write(address, b'\xc3')
        self.vm.hook_add(UC_HOOK_CODE, operation, begin=address, end=address)

    def option(self, slot, value, fmt='B'):
        self.put(self.option_storage[slot] + 0x30, fmt, value)

    def thread_id(self, vm, *_):
        assert vm.reg_read(x.UC_X86_REG_RCX) == HANDLE
        vm.reg_write(x.UC_X86_REG_EAX, self.tid)

    def lock(self, vm, *_):
        assert vm.reg_read(x.UC_X86_REG_RCX) == AFFINITY_LOCK
        vm.reg_write(x.UC_X86_REG_EAX, 0)

    def allocate(self, vm, *_):
        assert vm.reg_read(x.UC_X86_REG_RCX) == 0x30
        node = self.cursor
        self.cursor += 0x30
        assert self.cursor < ACTIVE_HEAD
        self.put(node, '48x')
        vm.reg_write(x.UC_X86_REG_RAX, node)

    def open_thread(self, vm, *_):
        args = tuple(vm.reg_read(r) for r in (x.UC_X86_REG_ECX, x.UC_X86_REG_EDX, x.UC_X86_REG_R8D))
        assert args == (0x60, 0, self.tid)
        self.api_calls.append(('open', self.tid))
        vm.reg_write(x.UC_X86_REG_RAX, OPENED_HANDLE if self.open_available else 0)

    def close_handle(self, vm, *_):
        handle = vm.reg_read(x.UC_X86_REG_RCX)
        assert handle == OPENED_HANDLE
        self.api_calls.append(('close', handle))
        vm.reg_write(x.UC_X86_REG_EAX, 1)

    def legacy(self, vm, *_):
        self.api_calls.append(('legacy', vm.reg_read(x.UC_X86_REG_RCX), vm.reg_read(x.UC_X86_REG_RDX)))
        vm.reg_write(x.UC_X86_REG_RAX, LEGACY_RESULT)

    def group(self, vm, *_):
        handle, arg, previous = (vm.reg_read(r) for r in (x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8))
        mask, *fields = self.get(arg, 'Q4H')
        assert handle == HANDLE and previous == PREVIOUS_GROUP and tuple(fields) == GROUP_FIELDS
        self.api_calls.append(('group', handle, mask, arg != GROUP_REQUEST))
        vm.reg_write(x.UC_X86_REG_EAX, GROUP_RESULT)

    def run(self, start, end, registers=(), *, return_address=False):
        self.put(STACK, 'Q', RETURN)
        self.vm.reg_write(x.UC_X86_REG_RSP, STACK if return_address else STACK-8)
        for reg, value in registers:
            self.vm.reg_write(reg, value)
        self.vm.emu_start(start, end, count=200_000)
        return self.vm.reg_read(x.UC_X86_REG_RIP)

    def call(self, start, *arguments):
        registers = zip((x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8)[:len(arguments)], arguments, strict=True)
        assert self.run(start, RETURN, registers, return_address=True) == RETURN
        return self.vm.reg_read(x.UC_X86_REG_RAX)

    def configure(self, mask, dual, isa):
        self.option(AFFINITY_OPTION, mask, 'I')
        self.option(DUAL_OPTION, dual)
        self.put(ISA, 'I', isa)
        self.put(SEATS, 'I', 4)
        self.put(AUTOMATIC, 'B', 0)
        pc = self.run(CONFIGURE, CONTINUE, ((x.UC_X86_REG_RAX, DATA),))
        assert pc in (CONTINUE, DISABLED)
        return ConfiguredPins(self.get(PINNED, 'Q')[0], self.get(SEATS, 'I')[0],
                              bool(self.get(AUTOMATIC, 'B')[0]), pc == CONTINUE)

    def populate_identities(self, identities):
        self.put(IDENTITIES, 'QQ', HEAD, 0)
        self.put(HEAD, '3QH', HEAD, HEAD, HEAD, 0x101)
        self.cursor = HEAD + 0x100
        for tid, mask in identities.items():
            self.put(THREAD_KEY, 'I', tid)
            slot = self.call(FIND_OR_INSERT, THREAD_KEY)
            self.put(slot, 'Q', mask)

    def identity(self, tid, pinned, identities, dual):
        self.populate_identities(identities)
        self.option(DUAL_OPTION, dual)
        self.put(AUTOMATIC, 'B', 0)
        self.put(PINNED, 'Q', pinned)
        self.put(THREAD_KEY, 'I', tid)
        assert self.run(ASSIGN, ASSIGNED, ((x.UC_X86_REG_R14, THREAD_KEY - 0x1C),)) == ASSIGNED
        size = len(identities.keys() | {tid})
        assert self.get(IDENTITY_SIZE, 'Q') == (size,)
        assigned = self.call(FIND_OR_INSERT, THREAD_KEY)
        for previous, mask in identities.items():
            self.put(THREAD_KEY, 'I', previous)
            assert self.get(self.call(FIND_OR_INSERT, THREAD_KEY), 'Q') == (mask,)
        assert self.get(IDENTITY_SIZE, 'Q') == (size,)
        return self.get(assigned, 'Q')[0]

    def set_threads(self, threads):
        nodes = put_address_tree(self, ACTIVE_HEAD, ((key, 0) for key in range(len(threads))))
        for key, (tid, selected, pinned) in enumerate(threads):
            self.put(nodes[key] - 8, 'IBB', tid, selected, pinned)
        self.put(THREADS, 'Q', ACTIVE_HEAD)

    def requests(self, *, request, process, pinned, performance, tid, threads, exclusive, identities, available=True):
        self.populate_identities(identities or {})
        self.set_threads(threads)
        self.option(IDENTITY_OPTION, identities is not None)
        self.option(EXCLUSIVE_OPTION, exclusive)
        self.put(PROCESS, 'Q', process)
        self.put(PINNED, 'Q', pinned)
        self.put(PERFORMANCE, 'Q', performance)
        self.tid, self.open_available = tid, available
        self.api_calls = []
        legacy_result = self.call(LEGACY, HANDLE, request)
        self.put(GROUP_REQUEST, 'Q4H', request, *GROUP_FIELDS)
        group_result = self.call(GROUP, HANDLE, GROUP_REQUEST, PREVIOUS_GROUP)
        assert self.get(GROUP_REQUEST, 'Q4H') == (request, *GROUP_FIELDS)
        return legacy_result, group_result, self.api_calls


def compare(image):
    probe, totals = AffinityProbe(image), Counter()
    startup = {}
    for mask, dual, isa in product((0, 1, 2, 0x15, 0x2A, 0x80000000, 0xC0000001, 0xFFFFFFFF), (0, 1, 0x80), (0, 1, 2)):
        native = probe.configure(mask, dual, isa)
        assert native == configured_pins(mask, bool(dual)), (mask, dual, isa, native)
        totals['configured_masks'] += 1
        if isa == 2 and dual in (0, 1):
            startup[f'{mask:#010x}/{dual}'] = native._asdict()

    bindings = (
        ('first', 0b1001100, {}, 2, False), ('skip_occupied', 0b1001100, {5: 4}, 2, False),
        ('existing', 4, {5: 4, 2: 1 << 63}, 2, False), ('existing_zero', 4, {2: 0}, 2, True),
        ('occupied_pairs', 0xCF, {10: 3, 3: 12}, 7, True), ('partial_overlap', 3, {3: 2}, 7, True),
        ('partial_pair', 5, {}, 7, True), ('no_candidate', 0, {}, 7, False),
        ('all_occupied', 0x102, {1: 2, 2: 0x100}, 7, False),
        ('all_occupied_pairs', 0xF, {9: 3, 6: 12}, 7, True),
        ('high_bit', 1 << 63, {}, 7, False), ('high_pair', 3 << 62, {}, 7, True),
    )
    identity = {}
    for name, mask, assignments, tid, dual in bindings:
        native = probe.identity(tid, mask, assignments, 0x80 if dual else 0)
        assert native == choose_identity_mask(tid, mask, assignments, dual), name
        identity[name] = dict(pinned_mask=mask, initial=assignments, thread_id=tid, dual_core=dual, chosen=native)
        totals['identity_assignments'] += 1
    for mask, dual, occupied in product(range(64), (False, True), ((), (1, 4), (3, 12, 48), (4, 0, 32), (1, 1, 3))):
        assignments = dict(zip((8, 5, 17), occupied))
        native = probe.identity(7, mask, assignments, int(dual))
        assert native == choose_identity_mask(7, mask, assignments, dual), (mask, dual, occupied, native)
        totals['identity_assignments'] += 1

    masks = ((1, 0xFF, 0x0C, 0xF0), (0xF5, 0xAB, 0x3C, 0x40), (0x86, 0x81, 0, 0x02),
             (0x222, 0, 0x222, 0xFD), (0, 0xCC, 0x33, 0xC0), ((1 << 64) - 1, 1 << 63, 3, 1 << 63))
    thread_states = ((), ((88, 0, 1),), ((88, 1, 0),), ((88, 2, 3), (13, 1, 1)), ((13, 1, 1), (0, 1, 1)))
    request_examples = {}
    for (request, process, pins, fast), threads, exclusive, identities, available in product(
            masks, thread_states, (0, 2), (None, {}, {88: 0}, {88: 0x80, 13: 2}), (False, True)):
        tid = 0 if threads and threads[-1][0] == 0 else 88
        active = pin_is_active(tid, threads)
        native_legacy, native_group, actual = probe.requests(
            request=request, process=process, pinned=pins, performance=fast, tid=tid, threads=threads,
            exclusive=exclusive, identities=identities, available=available)
        legacy = legacy_affinity_request(request, process, pins, fast, active=active, exclusive=bool(exclusive),
                                         thread_id=tid, identities=identities)
        group = group_affinity_request(request, process, pins, fast, active=active, exclusive=bool(exclusive))
        expected = []
        if active:
            expected.append(('open', tid))
            if available:
                if legacy is not None:
                    expected.append(('legacy', OPENED_HANDLE, legacy))
                expected.append(('close', OPENED_HANDLE))
        else:
            expected.append(('legacy', HANDLE, legacy))
        expected.append(('group', HANDLE, group, bool(active or exclusive and pins)))
        assert actual == expected, (request, process, pins, fast, threads, exclusive, identities, available, actual, expected)
        has_legacy = any(call[0] == 'legacy' for call in actual)
        assert (native_legacy, native_group) == (LEGACY_RESULT if has_legacy else 0, GROUP_RESULT)
        totals.update(legacy_requests=1, group_requests=1, legacy_forwarded=has_legacy, active=active)
        if request == 1 and exclusive and available:
            key = ('unselected' if not threads else 'active' if active else 'inactive')
            if key not in request_examples or active and identities == {88: 0x80, 13: 2}:
                request_examples[key] = dict(request=request, process=process, pinned=pins, performance=fast,
                                             thread_flags=threads, identities=identities, calls=actual)
    return dict(totals=dict(totals), configured_masks=startup, identity_bindings=identity, request_examples=request_examples)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    assert hashlib.sha256(args.dll.read_bytes()).hexdigest() == REFERENCE_SHA256
    image = pefile.PE(str(args.dll), fast_load=True)
    result = dict(dll_sha256=REFERENCE_SHA256, **observe(args.dll, image), **compare(image),
                  scope='Synthetic settings, topology masks, thread records and handles. The instruction replay records API arguments in emulated memory.')
    args.out.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
