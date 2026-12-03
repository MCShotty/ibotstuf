"""Trace admission to Intel's persistent reader and dispatch of a fresh profile worker."""

import argparse
from collections import Counter
from contextlib import closing
from hashlib import sha256, sha512
import json
from pathlib import Path
import sqlite3
import struct
from uuid import UUID

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x

from ibot.reference.translation_cache import eligible_cached_header
from ibot.reference.translation_metadata import read_translation_file
from .audit_intel_icp_call_candidates import TLS
from .audit_intel_module_writer_result import FILE_CALLER, FILE_CONSUMER, FILE_RETURN, LOG_END, LOG_NAME, LOG_START, LOG_TEXT
from .audit_intel_module_writer_result import RANGES as WRITER_RANGES
from .audit_intel_mixed_table_handoff import FAILED
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_relocation_serialization import vtable_class
from .audit_intel_static_image_emission import FIXUPS_REJECTED
from .audit_intel_module_identity import ModuleIdentityProbe
from .audit_intel_module_file_fingerprint import FingerprintProbe
from .audit_package_profile_identity import FILE_VIEW, fixture_image
from .audit_package_btf0 import PROFILE, TRACE_AGENT_SHA256
from .audit_package_trace_catalog import CatalogProbe, EVIDENCE, RANGES as CATALOG_RANGES, identity, read_catalog
from .audit_package_trace_response import AgentTraceResponseProbe, IntelTraceClientProbe, check_response
from .audit_intel_x86_shortening import map_ranges

AREA = 0x7200000
SP, FRAME, CHILD_SP = AREA + 0x10000, AREA + 0x10080, AREA + 0x23008
ITERATOR, SETTINGS, OPTION = AREA + 0x30000, AREA + 0x31000, AREA + 0x32000
COMPARE, DECIDED, AFTER_WRITE = 0x105b11, 0x105bdf, 0xc6a74
LOOKUP, LAUNCH, REQUEST = 0xae038, 0x1069bb, 0xb1998
CANCEL, NO_IDENTITIES, IDENTITY_FAILURE = 0xb3606, 0xb3624, 0xb35e8
CONNECT = 0x2612
STATE_VTABLE, PROFILE_WORKER, WRAPPER = 0x1ec5868, 0xb1870, 0xada10
NEXT_ITEM, END_ITEMS = 0x1053be, 0x106d5f
BUILD = (b'1125' + bytes(4), b'b406088059895db4')
SAVED = (x.UC_X86_REG_RBX, x.UC_X86_REG_RDI, x.UC_X86_REG_RSI, x.UC_X86_REG_R12,
         x.UC_X86_REG_R13, x.UC_X86_REG_R14, x.UC_X86_REG_R15, x.UC_X86_REG_RBP)

RANGES = {
    'initialize_strict_version_option': (0x675ec, 0x67701),
    'install_settings_slots': (0x67c69, 0x67c8c),
    'check_cache_format_build_and_image_identity': (0x9bae0, 0x9bd5b),
    'compare_headers_consume_cache_status_and_schedule_worker': (COMPARE, 0x106c89),
    'advance_input_module_iterator': (0x1053b0, 0x1053d8),
    'worker_arguments_and_callback': (WRAPPER, 0xada74),
    'dispatch_virtual_profile_worker': (0x549f0, 0x549f9),
    'prepare_identities_and_request_profile': (PROFILE_WORKER, 0xb199d),
    'collect_image_identities_and_match_the_input_count': (0xadfc0, 0xaecc9),
    'construct_guid_and_age': (0x1790, 0x18a5),
    'format_guid_fields': (0x8770, 0x88a0),
    'construct_module_identity_record': (0xb0d50, 0xb0e2f),
    'move_module_identity_record': (0xb11d0, 0xb12d9),
    'destroy_module_identity_record': (0xb15c0, 0xb1625),
    'enter_trace_request_with_selected_images': (0x2590, 0x2617),
    'valid_trace_handoff_to_profile_compiler': (0xb3458, 0xb3470),
    'join_local_worker': (0x3b6c9c, 0x3b6d01),
}
READER_RANGES = {key: WRITER_RANGES[key] for key in (
    'failed_static_relocation', 'failed_normal_relocation', 'writer_epilogue', 'file_caller_reads_writer_result',
    'file_caller_checks_named_record_and_returns', 'look_up_named_record', 'compare_file_names')}
DECISION_STOPS = (LAUNCH, CONNECT, CANCEL, NO_IDENTITIES, IDENTITY_FAILURE, NEXT_ITEM, END_ITEMS)


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, {**RANGES, **READER_RANGES})
    for site, mnemonic, arg in (
        (0x67681, 'mov', 'byte ptr [rax + 0x30], 1'), (0x676e9, 'lea', 'rax, [rbp + 0x4d0]'),
        (0x67c69, 'mov', 'rax, qword ptr [rbp + rsi*8 + 0x168]'), (0x67c88, 'mov', 'qword ptr [rdx + rsi*8], rax'),
        (0x105b18, 'mov', 'rax, qword ptr [rax + 0x368]'), (0x105b2e, 'call', '0x9bae0'),
        (0x105d08, 'je', '0x106460'), (0x105d3b, 'call', '0xcc020'), (0x105d95, 'jmp', '0x106b6f'),
        (0x106632, 'call', '0x54b00'), (LAUNCH, 'call', '0x16ff2a4'), (0xada72, 'call', 'rax'),
        (0x549f6, 'jmp', 'rax'), (0xb1916, 'call', '0xadfc0'), (REQUEST, 'call', '0x2590'),
        (0xb346a, 'call', '0xa1730'), (0x106b04, 'call', '0x3b6c9c'), (0x106c80, 'add', 'rsi, 8'),
    ):
        assert (code[site].mnemonic, code[site].op_str) == (mnemonic, arg), hex(site)
    name = image.get_string_at_rva(rip_target(code[0x67625], 1))
    assert name == b'Settings::StrictPersistentStorageVersionCheck' and 0x4d0 - 0x168 == 0x368
    strings = {rip_target(code[pc], 1): image.get_string_at_rva(rip_target(code[pc], 1))
               for pc in (0x9bb2c, 0x9bb43, 0x9bb5b, 0x105f11)}
    assert strings[rip_target(code[0x105f11], 1)] == b'Failed to load and active bted code for image: {}\n'
    first_id, second_id, build = (strings[rip_target(code[pc], 1)] for pc in (0x9bb2c, 0x9bb43, 0x9bb5b))
    assert BUILD == (build.ljust(8, b'\0'), second_id[:8] + first_id[:8])
    assert image.get_string_at_rva(rip_target(code[0x25d1], 1)) == b'get trace'
    guid_format = rip_target(code[0x885d], 1)
    strings[guid_format] = image.get_string_at_rva(guid_format)
    assert strings[guid_format] == b'{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}'
    assert rip_target(code[0x105b11], 1) == OPTIONS_GLOBAL
    assert (rip_target(code[0x10659b], 1), rip_target(code[0x106968], 1), rip_target(code[0x1069b4], 1)) == (
        STATE_VTABLE, 0x549f0, WRAPPER)
    target, = struct.unpack('<Q', image.get_data(STATE_VTABLE, 8))
    assert target - image.OPTIONAL_HEADER.ImageBase == PROFILE_WORKER
    image.parse_data_directories(directories=[1])
    imports = {e.address - image.OPTIONAL_HEADER.ImageBase: e.name for d in image.DIRECTORY_ENTRY_IMPORT for e in d.imports}
    for site, expected in ((LOOKUP, b'GetModuleHandleA'), (0x1062b2, b'OutputDebugStringA'),
                           (0x3b6cb5, b'WaitForSingleObjectEx'), (0x3b6ce0, b'CloseHandle')):
        assert imports[rip_target(code[site], 0)] == expected
    return ranges, strings, rip_target(code[0xe6d7d], 1), vtable_class(image, STATE_VTABLE)


class RetryProbe(ModuleIdentityProbe):
    def __init__(self, image, strings, catalog):
        super().__init__(image)
        self.catalog = catalog
        vm = self.machine
        helpers = ((0x3b4e9c, 0x3b4eac),)
        boundaries = tuple((addr, addr + 1) for addr in DECISION_STOPS)
        map_ranges(vm, image, (*RANGES.values(), *READER_RANGES.values(), *helpers, *boundaries),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(vm, image, tuple((p, p + len(s) + 1) for p, s in strings.items()), UC_PROT_READ, reuse_pages=True)
        map_ranges(vm, image, ((0x1eda734, 0x1eda735),), UC_PROT_READ, reuse_pages=True)
        globals_ = (OPTIONS_GLOBAL, catalog, 0x22191f0, 0x22501ec, 0x22502a8, 0x2254344, STATE_VTABLE)
        for page in sorted({p & -4096 for p in globals_}):
            if not any(lo <= page <= hi for lo, hi, _ in vm.mem_regions()):
                vm.mem_map(page, 4096, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_map(AREA, 0x40000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(STATE_VTABLE, 'Q', PROFILE_WORKER)
        self.put(OPTIONS_GLOBAL, 'Q', SETTINGS)
        self.put(SETTINGS + 0x368, 'Q', OPTION)
        self.put(TLS + 0x58, 'Q', AREA + 0x33000)
        self.put(AREA + 0x33000, 'Q', AREA + 0x33100)
        self.put(AREA + 0x33104, 'i', 100)
        self.put(0x22191f0, 'I', 0)
        for guard in (0x22501ec, 0x22502a8, 0x2254344):
            self.put(guard, 'i', 1)
        self.put(FRAME + 0x1ca8, 'Q', OPTION)
        vm.reg_write(x.UC_X86_REG_RBP, FRAME)
        vm.emu_start(0x67677, 0x67685, count=5)
        self.default_strict, = self.get(OPTION + 0x30, 'B')
        assert self.default_strict == 1
        for pc in DECISION_STOPS:
            vm.hook_add(UC_HOOK_CODE, lambda machine, *_: machine.emu_stop(), begin=pc, end=pc)
        services = (0x105cec, 0x105d3b, DECIDED, AFTER_WRITE, FILE_RETURN, FILE_CONSUMER,
                    0xce9c3, 0xce9d1, *LOG_START[1:], *LOG_NAME[1:], *LOG_TEXT[1:], *LOG_END[1:],
                    0x105fad, 0x105fd4, 0x1060bc, 0x10627f, 0x106295, 0x1062b2,
                    0x106632, 0x1067fb, 0x106807, 0x106a51, 0x106a90, 0x106ad0,
                    0x3b6cb5, 0x3b6ce0, 0x106b5e, 0x106b6a, 0xb18b8, 0xb18c1, 0xb1903, 0xb1916, 0xb1961, LOOKUP, REQUEST, 0x25dc)
        format_services = (0x887f, 0xae2c1, 0xae598, 0xae5bb, 0xae5ca, 0xae5db, 0xae933, 0xae942)
        for site in format_services:
            vm.hook_add(UC_HOOK_CODE, self.format_identity, begin=site, end=site)
        for site in services:
            vm.hook_add(UC_HOOK_CODE, self.service, begin=site, end=site)

    def cstring(self, address):
        return bytes(self.machine.mem_read(address, 256)).split(b'\0', 1)[0]

    def service(self, vm, pc, size, unused):
        a, b, c, _ = self.arguments()
        if pc == DECIDED:
            self.observations.append(('eligible', vm.reg_read(x.UC_X86_REG_SIL)))
            return
        if pc in (AFTER_WRITE, FILE_RETURN, FILE_CONSUMER):
            event = {AFTER_WRITE: 'writer_return', FILE_RETURN: 'reader_return', FILE_CONSUMER: 'reader_consumed'}[pc]
            self.observations.append((event, vm.reg_read(x.UC_X86_REG_AL)))
            return
        if pc == 0x105d3b:
            assert self.get_string(a) == self.name
            self.start_reader(a)
            return
        if pc == 0xce9c3:
            assert self.get_string(a) == self.name
            self.observations.append(('exact_record_cleanup',))
        elif pc in LOG_START:
            self.put(a + 0x29, 'B', 0)
        elif pc in (0x105fad, 0x105fd4):
            text = bytes(vm.mem_read(a, b - a))
            found = text.find(bytes([c & 255]))
            vm.reg_write(x.UC_X86_REG_RAX, b if found < 0 else a + found)
        elif pc == 0x1060bc:
            assert b == 0 and bytes(vm.mem_read(c, 1)) == b'}'
            buf, = self.get(FRAME, 'Q')
            addr, offset, limit = self.get(buf + 8, '3Q')
            arg, = self.get(FRAME + 0x10, 'Q')
            string, length = self.get(arg + 8, '2Q')
            assert bytes(vm.mem_read(string, length)) == self.name and offset + length <= limit
            vm.mem_write(addr + offset, self.name)
            self.put(buf + 0x10, 'Q', offset + length)
        elif pc in (0x10627f, 0x106295):
            addr, length, _, dest = self.get(a + 8, '4Q')
            data = self.get_string(dest) + bytes(vm.mem_read(addr, length))
            ptr, = self.get(dest, 'Q')
            assert len(data) <= self.get(dest + 24, 'Q')[0]
            vm.mem_write(ptr, data + b'\0')
            self.put(dest + 16, 'Q', len(data))
            self.put(a + 16, 'Q', 0)
        elif pc == 0x1062b2:
            expected = b'Failed to load and active bted code for image: ' + self.name + b'\n'
            assert self.cstring(a) == expected
            self.observations.append(('cached_image_failure_diagnostic',))
        elif pc == 0x106632:
            assert a == FRAME + 0x138
            self.observations.append(('register_worker',))
        elif pc == 0x106ad0:
            vm.reg_write(x.UC_X86_REG_EAX, 1)
        elif pc == 0x3b6cb5:
            assert (a, b & 0xffffffff, c) == (0x700, 0xffffffff, 0)
            vm.reg_write(x.UC_X86_REG_EAX, 0)
            self.observations.append(('wait_for_worker',))
        elif pc == 0x3b6ce0:
            assert a == 0x700
            vm.reg_write(x.UC_X86_REG_EAX, 1)
        elif pc == 0x106b5e:
            assert a == FRAME + 0x138
            self.observations.append(('unregister_worker',))
        elif pc == 0xb1916:
            self.destination = b
            start, end = self.get(a, '2Q')
            assert start == end or self.get_string(start) == self.name
            self.observations.append(('prepare_image_identities',))
            return
        elif pc == REQUEST:
            assert vm.reg_read(x.UC_X86_REG_R9) == self.destination
            assert self.get(vm.reg_read(x.UC_X86_REG_RSP) + 0x20, 'B') == (1,)
            return
        elif pc == LOOKUP:
            assert self.cstring(a) == self.name
            self.observations.append(('look_up_image', self.name.decode()))
            return
        vm.reg_write(x.UC_X86_REG_RIP, pc + size)

    def start_reader(self, name):
        vm = self.machine
        sp = vm.reg_read(x.UC_X86_REG_RSP) - 0x488 - 9 * 8
        frame = sp + 0x80
        self.put(sp + 0x488, '9Q', *(vm.reg_read(r) for r in SAVED), FILE_CONSUMER)
        vm.mem_write(frame + 0x3f0, vm.reg_read(x.UC_X86_REG_XMM6).to_bytes(16, 'little'))
        self.put(frame + 0x278, 'Q', name)
        self.observations.append(('cache_reader',))
        if self.writer_failure:
            writer_sp = sp - 0x1328 - 9 * 8
            self.put(writer_sp + 0x1328, '9Q', 0, 0, 0, 0, 0, 0, 0, frame, FILE_CALLER)
            vm.reg_write(x.UC_X86_REG_RSP, writer_sp)
            vm.reg_write(x.UC_X86_REG_RBP, writer_sp + 0x80)
            vm.reg_write(x.UC_X86_REG_RBX, 0x12340)
            vm.reg_write(x.UC_X86_REG_RIP, self.writer_failure)
        else:
            vm.reg_write(x.UC_X86_REG_RSP, sp)
            vm.reg_write(x.UC_X86_REG_RBP, frame)
            vm.reg_write(x.UC_X86_REG_EAX, 1)
            vm.reg_write(x.UC_X86_REG_RIP, FILE_CALLER)

    def until_stop(self, pc):
        self.machine.emu_start(pc, 0, count=100_000)
        actual = self.machine.reg_read(x.UC_X86_REG_RIP)
        assert actual in DECISION_STOPS, hex(actual)
        return actual

    def format_identity(self, vm, pc, size, unused):
        a, b, c, _ = self.arguments()
        frame = vm.reg_read(x.UC_X86_REG_RBP)
        if pc == 0x887f:
            text, length = self.get(b, '2Q')
            count, fields = self.get(c, '2Q')
            assert count == 11
            tags = self.get(fields, '11Q')
            values = self.get(fields + 8 * count, '11I')
            assert tags == tuple((2 << 60) + 4 * i for i in range(count))
            formatted = bytes(vm.mem_read(text, length)).decode().format(*values)
            self.put_string(a, formatted.encode())
            vm.reg_write(x.UC_X86_REG_RAX, a)
        elif pc == 0xae2c1:
            # Model the iostream buffer. Intel iterates the digest and sets the field
            # width, base and fill for every byte before calling the formatting sink.
            self.hex_output = bytearray()
            self.put(frame + 0xe0, 'Q', AREA + 0x35000)
            vm.reg_write(x.UC_X86_REG_RIP, 0xae524)
            return
        elif pc == 0xae598:
            assert b == 2
        elif pc == 0xae5ca:
            assert self.get(frame + 0x138, 'B') == (ord('0'),)
            assert self.get(frame + 0xf8, 'I')[0] & 0xe00 == 0x800 and b <= 255
            self.hex_output.extend(f'{b:02x}'.encode())
        elif pc == 0xae5db:
            assert len(self.hex_output) == 128
            self.put_string(frame + 0x1f0, bytes(self.hex_output))
            vm.reg_write(x.UC_X86_REG_RIP, 0xae74b)
            return
        vm.reg_write(x.UC_X86_REG_RIP, pc + size)

    def worker(self, outcome):
        vm = self.machine
        a, b, entry, descriptor = self.arguments()
        assert (a, b, entry) == (0, 0, WRAPPER)
        assert self.get(descriptor + 0x18, 'Q') == (FRAME + 0x380,)
        assert self.get(descriptor + 0x28, '2Q') == (FRAME + 0xf0, 0x549f0)
        parent = vm.context_save()
        self.observations.append(('start_worker',))
        self.basename = self.path = self.name
        self.loaded = self.path_available = self.mapped = outcome != 'failed'
        self.events = []
        names, names_end = self.get(FRAME + 0x380, '2Q')
        if outcome == 'empty':
            self.put(FRAME + 0x388, 'Q', names)
        vm.reg_write(x.UC_X86_REG_RSP, CHILD_SP)
        vm.reg_write(x.UC_X86_REG_RCX, descriptor)
        stop = self.until_stop(entry)
        assert stop == {'available': CONNECT, 'empty': NO_IDENTITIES, 'failed': IDENTITY_FAILURE}[outcome], hex(stop)
        self.put(FRAME + 0x388, 'Q', names_end)
        row, end = self.get(self.destination, '2Q')
        if stop == CONNECT:
            assert self.events == ['module_handle', 'module_path', 'map', 'unmap', 'close', 'close'] + (
                ['digest'] if self.worker_kind == 2 else [])
            assert end == row + 128 and self.get_string(row) == self.name
            assert vm.reg_read(x.UC_X86_REG_RDI) == self.destination
            guid, hashed = self.get(row + 0x48, 'B')[0], self.get(row + 0x78, 'B')[0]
            if self.worker_kind == 1:
                assert (guid, hashed) == (1, 0)
                value = self.get_string(row + 0x20).decode()
                age, = self.get(row + 0x40, 'Q')
                assert value == str(UUID(bytes_le=self.worker_identity[:16])) and age == int.from_bytes(self.worker_identity[16:], 'little')
                self.request = dict(name=self.name.decode(), rsds_info=dict(guid=value, age=age))
            else:
                assert (guid, hashed) == (0, 1) and self.get(row + 0x70, 'H') == (0x302,)
                value = self.get_string(row + 0x50).decode()
                assert value == self.digest.hex()
                self.request = dict(name=self.name.decode(), hash_info=dict(method='SHA512', content='File', value=value))
            self.record = bytearray(vm.mem_read(row, 128))
            self.record_text = {}
            for offset in (0, 0x20 if guid else 0x50):
                if self.get(row + offset + 24, 'Q')[0] >= 16:
                    self.record_text[offset] = self.get_string(row + offset)
            self.observations.append(('request_profile',))
        else:
            assert end == row and self.events == ([] if outcome == 'empty' else ['module_handle'])
            self.observations.append(('no_profile_request', outcome))
        vm.context_restore(parent)
        id_ptr, = self.get(SP + 0x28, 'Q')
        self.put(id_ptr, 'I', 2)
        vm.reg_write(x.UC_X86_REG_RAX, 0x700)
        return self.until_stop(0x1069c0)

    def file_digest(self, vm, address, size, data):
        if self.fingerprint_probe is not None:
            self.fingerprint = self.fingerprint_probe.fingerprint(self.file_bytes)
            self.digest = bytes.fromhex(self.fingerprint['sha512'])
        super().file_digest(vm, address, size, data)

    def route(self, module, encoded, parsed, current, strings, *, writer=FAILED, records=(), more=False,
              strict=None, version=None, flags=None, build=None, outcome='available', fingerprint_probe=None):
        self.observations, self.name, self.writer_failure, self.request = [], module, writer, None
        self.worker_kind, self.worker_identity = current
        self.fingerprint_probe, self.fingerprint = fingerprint_probe, None
        self.digest = current[1] if current[0] == 2 and fingerprint_probe is None else None
        guid, age = (current[1][:16], int.from_bytes(current[1][16:], 'little')) if current[0] == 1 else (bytes(16), 0)
        pe = fixture_image(guid, age, 2, b'RSDS' if current[0] == 1 else b'NB10')
        self.file_bytes = bytes(pe)
        self.machine.mem_write(FILE_VIEW, self.file_bytes)
        self.machine.mem_write(FRAME - 0x80, bytes(0x600))
        header = self.read(encoded)
        self.machine.mem_write(FRAME - 0x20, bytes(self.machine.mem_read(header, 0xc8)))
        header = FRAME - 0x20
        native_version = self.get(header + 0xc, '2I')
        assert native_version == (4, 0)
        assert self.get(header + 0x30, '8s16sH') == (parsed.build, parsed.build_id, parsed.header_flags)
        assert self.read_identity(header + 0x50) == (parsed.identity_type, parsed.identity)
        assert tuple(self.get_string(header + offset) for offset in (0x88, 0xa8)) == parsed.strings
        if version is not None:
            self.put(header + 0xc, '2I', *version)
            native_version = self.get(header + 0xc, '2I')
        if flags is not None:
            self.put(header + 0x48, 'H', flags)
            parsed = parsed._replace(header_flags=flags)
        if build is not None:
            self.machine.mem_write(header + 0x30, b''.join(build))
            parsed = parsed._replace(build=build[0], build_id=build[1])
        check_build = self.default_strict if strict is None else strict
        self.put(OPTION + 0x30, 'B', check_build)
        self.put(FRAME + 0x2e8, 'I', current[0])
        if current[0] == 1:
            self.machine.mem_write(FRAME + 0x2ec, current[1])
        elif current[0] == 2:
            p = self.reserve(max(len(current[1]), 1))
            self.machine.mem_write(p, current[1])
            self.put(FRAME + 0x300, '3Q', p, p + len(current[1]), p + len(current[1]))
        self.put_string(FRAME + 0xb8, strings[0])
        self.put_string(FRAME + 0x280, strings[1])
        self.put_string(FRAME + 0x348, module)
        names = self.reserve(0x20)
        self.put_string(names, module)
        self.put(FRAME + 0x380, '3Q', names, names + 32, names + 32)
        self.put(FRAME + 0xe0, '2Q', ITERATOR, ITERATOR + (16 if more else 8))
        table = self.reserve(max(1, 0x30 * len(records)))
        for i, name in enumerate(records):
            self.put(table + 0x30 * i, '2Q', 100 + i, 200 + i)
            self.put_string(table + 0x30 * i + 16, name)
        self.put(self.catalog, '2Q', table, table + 0x30 * len(records))
        self.machine.reg_write(x.UC_X86_REG_RBP, FRAME)
        self.machine.reg_write(x.UC_X86_REG_RSP, SP)
        stop = self.until_stop(COMPARE)
        predicted = eligible_cached_header(parsed, native_version, current, strings, BUILD if check_build else None)
        assert self.observations[0] == ('eligible', int(predicted))
        eligible = bool(self.observations[0][1])
        fresh = not eligible or bool(writer and module in records)
        if stop == LAUNCH:
            stop = self.worker(outcome)
        assert stop == (NEXT_ITEM if more else END_ITEMS) and self.machine.reg_read(x.UC_X86_REG_RSI) == ITERATOR + 8
        events = [event[0] for event in self.observations]
        assert ('cache_reader' in events) == eligible
        assert ('cached_image_failure_diagnostic' in events) == (fresh and eligible)
        assert events.count('writer_return') == int(eligible and bool(writer))
        if eligible:
            assert ('reader_consumed', int(not fresh)) in self.observations
        for event in ('register_worker', 'start_worker', 'wait_for_worker', 'unregister_worker'):
            assert events.count(event) == int(fresh), self.observations
        assert events.count('look_up_image') == int(fresh and outcome != 'empty')
        assert ('request_profile' in events) == (fresh and outcome == 'available')
        self.observations.append(('next_module' if more else 'end_of_modules',))
        return dict(eligible=eligible, requested=self.request, events=self.observations)


class WorkerCatalog(CatalogProbe):
    """Run the agent's lookup on the actual 128-byte record created by the translator."""

    def __init__(self, image, source):
        super().__init__(image)
        self.source = source

    def write_images(self, images):
        assert images == [self.source.request]
        row = self.source.record.copy()
        text = PROFILE + 0x2000
        for offset, value in self.source.record_text.items():
            length, capacity = struct.unpack_from('<2Q', row, offset + 16)
            assert length == len(value) and capacity >= max(16, length)
            self.vm.mem_write(text, value + b'\0')
            struct.pack_into('<Q', row, offset, text)
            text += capacity + 1
        self.vm.mem_write(PROFILE, bytes(row))
        record_digest = sha256(row)
        for value in self.source.record_text.values():
            record_digest.update(value + b'\0')
        self.record_with_strings_sha256 = record_digest.hexdigest()


def control_cases(name, current, labels):
    first, second = labels
    for case, tested in (('empty_first', (b'', second)), ('different_first', (first.upper(), second)),
                         ('shorter_first', (first[:-1], second)), ('empty_second', (first, b'')),
                         ('different_second', (first, second.upper()))):
        yield case, current, tested, {}
    for case, fields in (
        ('format_major', dict(version=(3, 0))), ('format_minor', dict(version=(4, 1))),
        ('low_flag_zero', dict(flags=0)), ('low_flag_nonzero', dict(flags=0x80)),
        ('high_flag_nonzero', dict(flags=0x101)),
        ('stale_build', dict(build=(b'1124' + bytes(4), BUILD[1]))),
        ('stale_build_id', dict(build=(BUILD[0], BUILD[1][:-1] + b'X'))),
        ('version_check_off_with_stale_build', dict(strict=False, build=(bytes(8), bytes(16)))),
        ('missing_image', dict(records=(name,), outcome='failed')),
        ('empty_worker_input', dict(records=(name,), outcome='empty')),
        ('prefix_named_record', dict(records=(name[:-1], name + b'.old'))),
    ):
        yield case, current, labels, fields
    yield 'unrecognized_identity_kind', (3, b''), labels, dict(outcome='failed')
    kind, value = current
    yield 'changed_first_identity_byte', (kind, bytes([value[0] ^ 1]) + value[1:]), labels, {}
    if kind == 2:
        yield 'shorter_digest', (kind, value[:-1]), labels, dict(outcome='failed')


def audit(dll, tables, members):
    if sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Expected Intel translator 1.0.10072.1125')
    img = pefile.PE(str(dll), fast_load=True)
    ranges, strings, catalog_global, worker_type = observe(dll, img)
    retry = RetryProbe(img, strings, catalog_global)
    agent, msi_hashes, _, images, rows, files = read_catalog(tables, members)
    agent_path = members / agent['member']
    assert sha256(agent_path.read_bytes()).hexdigest() == TRACE_AGENT_SHA256
    agent_image = pefile.PE(str(agent_path), fast_load=True)
    code, agent_ranges = observe_instruction_ranges(agent_path, agent_image, CATALOG_RANGES)
    schema, upsert = (agent_image.get_string_at_rva(rip_target(code[pc], 1)).decode() for pc in (0x4959e, 0x49f3b))
    producer = AgentTraceResponseProbe(agent_image)
    consumer = IntelTraceClientProbe(pefile.PE(str(dll), fast_load=True))
    lookup = WorkerCatalog(agent_image, retry)
    expected_ids = {r[5]: r[0] for r in rows}
    known_responses = json.loads((EVIDENCE / 'package-trace-response.json').read_bytes())['responses']
    totals, profiles, controls, paths, delivered = Counter(), {}, {}, {}, {}

    def compare(name, encoded, parsed, current, labels, **kwargs):
        result = retry.route(name, encoded, parsed, current, labels, **kwargs)
        events = result['events']
        sequence = tuple(e[0] for e in events)
        path_index = paths.setdefault(sequence, len(paths) + 1)
        output = dict(path=path_index, cache_eligible=result['eligible'])
        for event, *values in events:
            if event in ('writer_return', 'reader_return'):
                output[event] = values[0]
        totals['cases'] += 1
        totals['eligible_headers'] += result['eligible']
        totals['fresh_workers'] += 'start_worker' in sequence
        totals['worker_waits'] += 'wait_for_worker' in sequence
        if result['requested']:
            item = result['requested']
            chosen = lookup.lookup(db, [item])
            assert chosen == expected_ids.get(identity(item))
            output.update(request_identity=identity(item), record_with_strings_sha256=lookup.record_with_strings_sha256,
                          selected_trace=chosen)
            totals['profile_requests'] += 1
            totals['catalog_hits'] += chosen is not None
            if chosen is not None and chosen not in delivered:
                file_name = chosen + '.bin'
                profile = (members / files[file_name]['member']).read_bytes()
                response = producer.response(profile, chosen.encode())
                proof = check_response(profile, response, consumer.decode(response), chosen.encode())
                assert dict(input_sha256=sha256(profile).hexdigest(), **proof) == known_responses[file_name]
                delivered[chosen] = dict(profile_sha256=sha256(profile).hexdigest(), response_sha256=proof['sha256'],
                                         branch_records=proof['rows']['40'], interval_records=proof['rows']['32'])
        return output

    def make_file(kind, value, labels):
        encoded = retry.prepare(((), (), ()), (), kind, value, labels, b'fixture compressed bytes')
        file_data = retry.write()
        parsed = read_translation_file(file_data)
        assert (parsed.build, parsed.build_id, parsed.header_flags) == (*BUILD, 1)
        return encoded, parsed, sha256(file_data).hexdigest()

    with closing(sqlite3.connect(':memory:')) as db:
        db.execute(schema)
        db.executemany(upsert, rows)
        controlled_kinds = set()
        for image, row in zip(images, rows, strict=True):
            name, trace = image['name'].encode(), row[0]
            if 'rsds_info' in image:
                info = image['rsds_info']
                current = (1, UUID(info['guid']).bytes_le + struct.pack('<I', info['age']))
            else:
                current = (2, bytes.fromhex(image['hash_info']['value']))
            kind, value = current
            labels = (trace.encode(), b'')
            encoded, parsed, file_digest = make_file(kind, value, labels)
            cursor, allocations = retry.cursor, retry.allocations.copy()
            changed = value[:-1] + bytes([value[-1] ^ 1])
            cases = {}
            for label, actual, kwargs in (
                ('unlisted_runtime_rejection', current, dict(records=(name.upper(),), more=True)),
                ('unlisted_static_rejection', current, dict(writer=FIXUPS_REJECTED)),
                ('listed_runtime_rejection', current, dict(records=(b'other.dll', name), more=True)),
                ('listed_static_rejection', current, dict(records=(name,), writer=FIXUPS_REJECTED)),
                ('supplied_writer_success', current, dict(records=(name,), writer=None)),
                ('changed_image_identity', (kind, changed), dict(records=(name,), more=True)),
            ):
                retry.cursor, retry.allocations = cursor, allocations.copy()
                cases[label] = compare(name, encoded, parsed, actual, labels, **kwargs)
            assert cases['listed_runtime_rejection']['selected_trace'] == cases['listed_static_rejection']['selected_trace'] == trace
            assert cases['changed_image_identity']['selected_trace'] is None
            profiles[trace] = dict(module=name.decode(), cache_file_sha256=file_digest, cases=cases)
            if kind not in controlled_kinds:
                controlled_kinds.add(kind)
                labels = (trace.encode(), b'compiler fixture label')
                encoded, parsed, _ = make_file(kind, value, labels)
                cursor, allocations = retry.cursor, retry.allocations.copy()
                extra = {}
                for label, actual, tested, kwargs in control_cases(name, current, labels):
                    retry.cursor, retry.allocations = cursor, allocations.copy()
                    extra[label] = compare(name, encoded, parsed, actual, tested, **kwargs)
                controls[name.decode()] = extra

        sample_pe = bytes(fixture_image(bytes(16), 0, 2, b'NB10'))
        file_identity = (2, sha512(sample_pe).digest())
        labels, name = (b'local sample', b''), b'local-sample.dll'
        encoded, parsed, _ = make_file(*file_identity, labels)
        local = compare(name, encoded, parsed, file_identity, labels, records=(name,),
                        fingerprint_probe=FingerprintProbe(img))
        assert retry.file_bytes == sample_pe and retry.fingerprint['sha512'] == file_identity[1].hex()
        assert local['request_identity'] == 'SHA512_File_' + file_identity[1].hex() and local['selected_trace'] is None
        local_file = dict(module=name.decode(), sha256=sha256(sample_pe).hexdigest(), fingerprint=retry.fingerprint,
                          observed=local)

    assert len(profiles) == len(delivered) == 32 and controlled_kinds == {1, 2}
    totals.update(distinct_profiles_delivered=len(delivered), branch_records_delivered=sum(x['branch_records'] for x in delivered.values()),
                  interval_records_delivered=sum(x['interval_records'] for x in delivered.values()))
    return dict(dll_sha256=REFERENCE_SHA256, trace_agent_sha256=TRACE_AGENT_SHA256, msi_table_sha256=msi_hashes,
                translator_ranges=ranges, agent_ranges=agent_ranges, worker_class=worker_type, default_strict_version=retry.default_strict,
                paths={idx: seq for seq, idx in paths.items()}, profiles=profiles, controls=controls,
                local_file_control=local_file, delivered=delivered,
                totals=dict(totals), scope=[
                    'Intel-generated AGLF headers, shipped module identities and native cached-writer rejection epilogues',
                    'Constructed PE debug directories for CodeView and supplied file digests for the two SHA-512 manifest identities',
                    'The separate local PE control ran the original scalar SHA-512 over the same bytes supplied to the module reader',
                    'Original worker and image record contents. Heap string addresses are relocated into the private agent address space',
                    'Modeled Windows file and thread services, formatting sinks, cleanup and transport. Host SQLite executes the original queries',
                    'The successful writer status and empty worker input are explicit controls. Observation ends at acceptance of the trace response',
                ])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('tables', type=Path)
    parser.add_argument('--members', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.tables, args.members), indent=2) + '\n')
