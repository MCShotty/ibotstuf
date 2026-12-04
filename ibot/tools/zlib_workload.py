"""Measure an independent Windows zlib workload and compare public functions in a private x64 machine."""

from collections import Counter
import hashlib
import struct
import zlib

import capstone
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
from unicorn import x86_const as x


MODULE = 'zlib1.dll'
MODULE_SHA256 = 'c17c73cb781ed3b14f7a9b5b28bf59a7ff45af2b8f3f869bd40ef219c2f57688'
PROFILE_BASES = (0x241b90000, 0x7f0000000000)
IMPORTS, RETURN, HEAP, STACK = 0x58000000, 0x5800f000, 0x68000000, 0x71000000


def workload_inputs():
    text = (b'The best block order depends on the instructions that actually run.\n' * 110)[:6144]
    random = b''.join(hashlib.sha256(struct.pack('<I', i)).digest() for i in range(128))
    mixed = b''.join(text[32*i:32*i+48] + random[16*i:16*i+24] for i in range(85))
    return {'text': text, 'high_entropy': random, 'mixed': mixed}


class BranchTrace:
    def __init__(self, base):
        self.base = base
        self.decode = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.decode.detail = True
        self.instructions, self.branches, self.intervals = {}, Counter(), Counter()
        self.visits = 0
        self.first = self.previous = None

    def transition(self, dest):
        if self.previous is None:
            self.first = dest
            return
        pc, size, repeated, unconditional, conditional = self.previous
        if repeated and pc == dest:
            return
        if unconditional or (conditional and dest != pc + size):
            assert self.first is not None and self.first <= pc
            self.intervals[self.first-self.base, pc-self.base] += 1
            if dest is not None:
                self.branches[pc-self.base, dest-self.base] += 1
            self.first = dest
        else:
            assert dest == pc + size

    def observe(self, vm, pc, size):
        self.transition(pc)
        if pc not in self.instructions:
            inst, = self.decode.disasm(bytes(vm.mem_read(pc, size)), pc)
            always = inst.group(capstone.CS_GRP_CALL) or inst.group(capstone.CS_GRP_RET) or inst.mnemonic == 'jmp'
            conditional = inst.group(capstone.CS_GRP_JUMP) or inst.mnemonic.startswith(('j', 'loop'))
            self.instructions[pc] = pc, size, inst.mnemonic.startswith('rep'), always, conditional
        self.previous = self.instructions[pc]
        self.visits += 1

    def leave(self):
        self.transition(None)
        self.first = self.previous = None


class ZlibMachine:
    def __init__(self, raw, base, *, trace=None, linked=b'', output_rva=0):
        self.base, self.trace = base, trace
        image = pefile.PE(data=raw)
        self.exports = {e.name.decode('ascii'): e.address for e in image.DIRECTORY_ENTRY_EXPORT.symbols}
        self.vm = Uc(UC_ARCH_X86, UC_MODE_64)
        self.vm.mem_map(base, (image.OPTIONAL_HEADER.SizeOfImage+4095) & -4096)
        self.vm.mem_write(base, image.get_memory_mapped_image(ImageBase=base))
        self.vm.mem_map(IMPORTS, 65536)
        self.vm.mem_map(HEAP, 0x2000000)
        self.vm.mem_map(STACK, 0x80000)
        self.output = base + output_rva
        self.output_end = self.output + len(linked)
        if linked:
            self.vm.mem_map(self.output, (len(linked)+4095) & -4096)
            self.vm.mem_write(self.output, linked)
        self.imports, self.import_calls, self.translated_visits = {}, Counter(), Counter()
        for lib in image.DIRECTORY_ENTRY_IMPORT:
            for entry in lib.imports:
                address = IMPORTS + 16*len(self.imports)
                self.imports[address] = entry.name.decode('ascii')
                self.vm.mem_write(address, b'\xc3')
                # pefile rebases both the import addresses and the optional header.
                slot = base + entry.address - image.OPTIONAL_HEADER.ImageBase
                self.vm.mem_write(slot, struct.pack('<Q', address))
        section, = (s for s in image.sections if s.IMAGE_SCN_MEM_EXECUTE)
        self.text = base + section.VirtualAddress
        self.text_end = self.text + section.Misc_VirtualSize
        self.next_free, self.live = HEAP, set()
        self.vm.hook_add(UC_HOOK_CODE, self.instruction)

    def allocate(self, length):
        address = (self.next_free+15) & -16
        self.next_free = address + max(16, length)
        assert self.next_free <= HEAP + 0x2000000
        self.live.add(address)
        return address

    def buffer(self, body):
        place = self.allocate(len(body))
        self.vm.mem_write(place, body)
        return place

    def instruction(self, vm, pc, size, _):
        if self.text <= pc < self.text_end:
            if self.trace is not None:
                self.trace.observe(vm, pc, size)
            return
        if self.output <= pc < self.output_end:
            self.translated_visits[pc-self.output] += 1
            return
        if self.trace is not None:
            self.trace.leave()
        name = self.imports[pc]
        self.import_calls[name] += 1
        a, b, size = (vm.reg_read(r) for r in (x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8))
        if name == 'malloc':
            result = self.allocate(a)
        elif name == 'free':
            if a:
                self.live.remove(a)
            result = 0
        elif name == 'memcpy':
            if size:
                vm.mem_write(a, bytes(vm.mem_read(b, size)))
            result = a
        elif name == 'memset':
            if size:
                vm.mem_write(a, bytes((b & 255,))*size)
            result = a
        else:
            raise ValueError(f'Unexpected zlib import during workload: {name}')
        vm.reg_write(x.UC_X86_REG_RAX, result)

    def call(self, entry, *args):
        address = self.base + self.exports[entry] if isinstance(entry, str) else entry
        sp = STACK + 0x70008
        self.vm.mem_write(sp, struct.pack('<Q', RETURN) + bytes(0x60))
        for r, value in zip((x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8, x.UC_X86_REG_R9), args):
            self.vm.reg_write(r, value)
        for i, value in enumerate(args[4:]):
            self.vm.mem_write(sp+0x28+8*i, struct.pack('<Q', value))
        self.vm.reg_write(x.UC_X86_REG_RSP, sp)
        self.vm.emu_start(address, RETURN, count=15_000_000)
        assert self.vm.reg_read(x.UC_X86_REG_RIP) == RETURN and self.vm.reg_read(x.UC_X86_REG_RSP) == sp+8
        if self.trace is not None:
            self.trace.leave()
        return self.vm.reg_read(x.UC_X86_REG_RAX) & 0xffffffff

    def uint32(self, address):
        return struct.unpack('<I', self.vm.mem_read(address, 4))[0]


def decompression_outputs(guest):
    """Exercise the three ordinary zlib inputs at four levels and verify the full recovered contents."""
    for label, body in workload_inputs().items():
        for level in (0, 1, 6, 9):
            packed = zlib.compress(body, level)
            src, dest = guest.buffer(packed), guest.allocate(len(body) + 16)
            length = guest.buffer(struct.pack('<I', len(body) + 16))
            assert guest.call('uncompress', dest, length, src, len(packed)) == 0
            actual = bytes(guest.vm.mem_read(dest, guest.uint32(length)))
            assert actual == body
            yield [label, level, hashlib.sha256(actual).hexdigest()]


def exercise_workload(guest):
    cases = []
    for label, body in workload_inputs().items():
        src = guest.buffer(body)
        assert guest.call('crc32', 0, src, len(body)) == zlib.crc32(body)
        assert guest.call('adler32', 1, src, len(body)) == zlib.adler32(body)
        for level in (0, 1, 6, 9):
            capacity = 64+len(body)*2
            dest, length = guest.allocate(capacity), guest.buffer(struct.pack('<I', capacity))
            before = guest.live.copy()
            assert guest.call('compress2', dest, length, src, len(body), level) == 0 and before == guest.live
            written = guest.uint32(length)
            assert 0 < written <= capacity
            packed = bytes(guest.vm.mem_read(dest, written))
            assert zlib.decompress(packed) == body
            recovered = guest.allocate(len(body)+16)
            length = guest.buffer(struct.pack('<I', len(body)+16))
            before = guest.live.copy()
            assert guest.call('uncompress', recovered, length, dest, written) == 0 and before == guest.live
            assert guest.uint32(length) == len(body) and bytes(guest.vm.mem_read(recovered, len(body))) == body
            cases.append([label, level, len(body), len(packed), hashlib.sha256(packed).hexdigest(),
                          packed == zlib.compress(body, level)])
    return cases


def measure_workload(raw, base):
    trace = BranchTrace(base)
    guest = ZlibMachine(raw, base, trace=trace)
    cases = exercise_workload(guest)
    branches = [(a, b, n, 0) for (a, b), n in sorted(trace.branches.items())]
    intervals = [(a, b, n) for (a, b), n in sorted(trace.intervals.items())]
    return dict(cases=cases, instructions=trace.visits, host_zlib=zlib.ZLIB_RUNTIME_VERSION,
                imports=dict(sorted(guest.import_calls.items()))), branches, intervals


def check_translated_exports(raw, base, body, output_rva, records):
    ranges = {r[0]: ((r[3], r[4]), (r[5], r[6])) for r in records}
    return execute_translated_exports(raw, base, body, output_rva, ranges)


CHECKSUM_ORACLES = {'adler32': zlib.adler32, 'adler32_z': zlib.adler32, 'crc32_z': zlib.crc32}


def checksum_cases(data, names):
    for name in names:
        for size in sorted({0, 1, 16, 32, 256, 1023, min(5551, len(data)), len(data)}):
            for seed in (0, 1, 0xfedcba98):
                yield name, seed, size, CHECKSUM_ORACLES[name](data[:size], seed)


def execute_translated_exports(raw, base, body, output_rva, ranges, *, report_entries=False,
                               checksum_exports=tuple(CHECKSUM_ORACLES)):
    guest = ZlibMachine(raw, base, linked=body, output_rva=output_rva)
    starts = {rva: guest.output + hot[0] for rva, (hot, _) in ranges.items() if hot[0] < hot[1]}
    version = guest.buffer(b'1.3.1\0')
    cases = Counter()
    for data in workload_inputs().values():
        ptr = guest.buffer(data)
        for name, seed, size, expected in checksum_cases(data, checksum_exports):
            for entry in (name, starts[guest.exports[name]]):
                assert guest.call(entry, seed, ptr, size) == expected
            cases[name] += 1
        for level in (0, 1, 6, 9):
            packed = zlib.compress(data, level)
            source = guest.buffer(packed)
            for entry in ('inflate', starts[guest.exports['inflate']]):
                stream = guest.buffer(bytes(88))
                dest = guest.allocate(len(data)+32)
                assert guest.call('inflateInit_', stream, version, 88) == 0
                guest.vm.mem_write(stream, struct.pack('<QI4xQI', source, len(packed), dest, len(data)+32))
                assert guest.call(entry, stream, 4) == 1
                assert (guest.uint32(stream+8), guest.uint32(stream+12)) == (0, len(packed))
                assert (guest.uint32(stream+24), guest.uint32(stream+28)) == (32, len(data))
                assert bytes(guest.vm.mem_read(dest, len(data))) == data
                assert guest.call('inflateEnd', stream) == 0
            cases['inflate'] += 1

    regions = [(span[0], span[1], temperature) for hot, cold in ranges.values()
               for span, temperature in ((hot, 'hot'), (cold, 'cold')) if span and span[0] < span[1]]
    visits = Counter()
    for offset, n in guest.translated_visits.items():
        temperature, = (t for lo, hi, t in regions if lo <= offset < hi)
        visits[temperature] += n
    entries = {}
    if report_entries:
        entries['entry_visits'] = {rva: guest.translated_visits[absolute - guest.output] for rva, absolute in starts.items()}
    return dict(cases=dict(cases), distinct_instruction_addresses=len(guest.translated_visits), **entries,
                instruction_visits=dict(sorted(visits.items())))
