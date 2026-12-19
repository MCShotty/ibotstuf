"""Replay the packaged compiler library's static initialization for offline compiler comparisons."""

from collections import Counter
import hashlib
import struct

from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x

from .audit_intel_ext_tsp_inputs import NO_THREADS
from .audit_intel_profile_jump_table_counts import JUMP_TABLES
from .audit_intel_split_scheduler import BATCHES, THREADS
from .audit_intel_x86_native_decode import RETURN, TLS
from .audit_package_mono_compiler_intake import Compiler, MODULE
from .audit_package_mono_module_discovery import fingerprint


CRT_BEGIN, CRT_END = 0x1fc6940, 0x1fc9380
FIRST_COMPILER_CTOR, LAST_COMPILER_CTOR = 0x2089f0, 0x26a120
REGISTER_EXIT = 0x3ba790
STREAMS = (0x7ee0, 0x7ee1, 0x7ee2)
PROCESS = 2**64 - 1


class InitializedCompiler(Compiler):
    def __init__(self, image, module, raw, loaded, *, filename=MODULE):
        self.mutex_depth = Counter()
        super().__init__(image, module, raw, loaded, filename=filename)
        self.last_error = 0
        self.exit_callbacks = []
        self.install_services(image)
        self.startup = self.initialize(image)

    def mutex(self, vm, pc, size, acquire):
        address = vm.reg_read(x.UC_X86_REG_RCX)
        if acquire:
            assert not self.mutex_depth[address] or self.get(address, 'I')[0] & 0x100
            self.locked.add(address)
            self.mutex_depth[address] += 1
        else:
            assert self.mutex_depth[address] > 0
            self.mutex_depth[address] -= 1
            if not self.mutex_depth[address]:
                self.locked.remove(address)
        vm.reg_write(x.UC_X86_REG_RAX, 0)

    def install_services(self, image):
        services = (
            'RtlPcToFileHeader', 'GetStdHandle', 'GetFileType', 'GetConsoleMode', 'GetConsoleScreenBufferInfo',
            'WakeAllConditionVariable', 'GetLogicalProcessorInformationEx', 'GetLastError', 'GetProcessAffinityMask',
            'GetProcessGroupAffinity', 'GetProcessHeap', 'GetStartupInfoW', 'InitializeCriticalSectionEx',
            'InitializeCriticalSectionAndSpinCount', 'SetFilePointerEx', 'GetFileInformationByHandle',
            'GetFinalPathNameByHandleW',
        )
        imports = {i.name.decode(): i.address for lib in image.DIRECTORY_ENTRY_IMPORT for i in lib.imports if i.name}
        for i, name in enumerate(services):
            if name in imports:
                stub = RETURN + 0xed0 + 8*i
                self.put(imports[name], 'Q', stub)
                self.vm.mem_write(stub, b'\xc3')
                self.vm.hook_add(UC_HOOK_CODE, self.startup_service, begin=stub, end=stub, user_data=name)
        address = self.base + REGISTER_EXIT
        self.vm.mem_write(address, b'\xc3')
        self.vm.hook_add(UC_HOOK_CODE, self.register_exit, begin=address, end=address)

    def register_exit(self, vm, pc, size, tag):
        self.exit_callbacks.append(vm.reg_read(x.UC_X86_REG_RCX) - self.base)
        vm.reg_write(x.UC_X86_REG_RAX, 0)

    def topology(self, relation, destination, length):
        # SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX for one active core in group zero.
        if relation == 4:
            record = bytearray(80)
            struct.pack_into('<IIHH', record, 0, 4, len(record), 1, 1)
            struct.pack_into('<BB', record, 32, 64, 1)
            struct.pack_into('<Q', record, 72, 1)
        else:
            assert relation == 0
            record = bytearray(48)
            struct.pack_into('<II', record, 0, 0, len(record))
            struct.pack_into('<H', record, 30, 1)
            struct.pack_into('<Q', record, 32, 1)
        capacity, = self.get(length, 'I')
        self.put(length, 'I', len(record))
        if not destination or capacity < len(record):
            self.last_error = 122
            return 0
        self.vm.mem_write(destination, bytes(record))
        return 1

    def startup_service(self, vm, pc, size, name):
        first, second, third, fourth = (vm.reg_read(r) for r in
                                        (x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8, x.UC_X86_REG_R9))
        value = 1
        if name == 'RtlPcToFileHeader':
            assert self.base <= first < self.base + self.compiler_size
            self.put(second, 'Q', self.base)
            value = self.base
        elif name == 'GetLogicalProcessorInformationEx':
            value = self.topology(first, second, third)
        elif name == 'GetProcessGroupAffinity':
            assert first == PROCESS
            capacity, = self.get(second, 'H')
            self.put(second, 'H', 1)
            if third and capacity:
                self.put(third, 'H', 0)
            else:
                self.last_error, value = 122, 0
        elif name == 'GetProcessAffinityMask':
            assert first == PROCESS
            self.put(second, 'Q', 1)
            self.put(third, 'Q', 1)
        elif name == 'GetLastError':
            value = self.last_error
        elif name == 'GetProcessHeap':
            value = 0x7190
        elif name == 'GetStartupInfoW':
            vm.mem_write(first, struct.pack('<I100x', 104))
            value = 0
        elif name in ('InitializeCriticalSectionEx', 'InitializeCriticalSectionAndSpinCount', 'WakeAllConditionVariable'):
            assert first
        elif name == 'GetStdHandle':
            value = {0xfffffff6: STREAMS[0], 0xfffffff5: STREAMS[1], 0xfffffff4: STREAMS[2]}[first & 0xffffffff]
        else:
            assert first in STREAMS
            if name == 'SetFilePointerEx':
                assert second == 0 and fourth == 1
                if third:
                    self.put(third, 'Q', 0)
            elif name == 'GetFileInformationByHandle':
                vm.mem_write(second, struct.pack('<13I', 0x80, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, first))
            elif name == 'GetFinalPathNameByHandleW':
                assert fourth == 2
                path = rf'\Device\HarddiskVolume1\{first}.log'
                value = len(path) + 1
                if third > len(path):
                    vm.mem_write(second, path.encode('utf-16le') + bytes(2))
                    value = len(path)
            elif name in ('GetConsoleMode', 'GetConsoleScreenBufferInfo'):
                value = 0
            else:
                assert name == 'GetFileType'
        vm.reg_write(x.UC_X86_REG_RAX, value)

    def initialize(self, image):
        self.compiler_size = image.OPTIONAL_HEADER.SizeOfImage
        image.parse_data_directories(directories=[9])
        tls = image.DIRECTORY_ENTRY_TLS.struct
        template = image.get_data(tls.StartAddressOfRawData-self.base, tls.EndAddressOfRawData-tls.StartAddressOfRawData)
        slot, = self.get(tls.AddressOfIndex, 'I')
        tls_array, = self.get(TLS + 0x58, 'Q')
        thread, = self.get(tls_array + 8*slot, 'Q')
        self.vm.mem_write(thread, template)
        assert self.get(thread + 4, 'i') == (-2**31,)
        for routine in (0x1717880, 0x17178d8):
            assert self.call(routine) & 0xff == 1

        raw = image.get_data(CRT_BEGIN, CRT_END-CRT_BEGIN)
        entries = [va-self.base for va, in struct.iter_unpack('<Q', raw) if va]
        start, stop = entries.index(FIRST_COMPILER_CTOR), entries.index(LAST_COMPILER_CTOR)+1
        selected = [r for r in entries[start:stop] if FIRST_COMPILER_CTOR <= r <= LAST_COMPILER_CTOR]
        assert len(entries) == 1351 and len(selected) == 1313
        for rva in selected:
            self.call(rva)
        assert not self.locked
        defaults = {name: self.get(self.base+rva, fmt)[0] for name, rva, fmt in (
            ('jump_tables', JUMP_TABLES, 'B'), ('no_threads', NO_THREADS, 'B'),
            ('threads', THREADS, 'I'), ('batches', BATCHES, 'I'))}
        assert list(defaults.values()) == [1, 1, 1, 20]
        return dict(crt_entries=len(entries), initializers=fingerprint(selected), exit_callbacks=fingerprint(self.exit_callbacks),
                    tls_bytes=len(template), tls_sha256=hashlib.sha256(template).hexdigest(), defaults=defaults)
