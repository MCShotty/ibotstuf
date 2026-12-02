"""Compare the original Intel library's cached CPU dispatch and six numerical memory implementations."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
from unicorn import x86_const as x86

from ibot.reference.memory_dispatch import FULL_FEATURES, INTERMEDIATE_FEATURES, memory_implementation
from .audit_intel_packaged_absolute_tables import ROUTINES
from .audit_intel_packaged_switch_execution import FILL_LIMIT, MODE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target


ENTRIES = {'fill': 0x203A30, 'copy': 0x203AD0}
TARGETS = {'fill': {'baseline': 0x172CE00, 'intermediate': 0x172AAA0, 'full': 0x203B60},
           'copy': {'baseline': 0x172C760, 'intermediate': 0x172B490, 'full': 0x206890}}
CACHES = {'fill': 0x2254680, 'copy': 0x2254688}
FEATURES, INITIALIZE = 0x22546A0, 0x205A90
STACK, DONE = 0x7404008, 0x7407000
REGISTERS = (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8,
             x86.UC_X86_REG_RBX, x86.UC_X86_REG_RSI, x86.UC_X86_REG_RDI)
SEEDS = (0x21000400, 0x3456789AB, 0x4F, 0xBA1201, 0xBA1202, 0xBA1203)


def observe(path, image):
    code, ranges = observe_instruction_ranges(path, image, {
        'fill_full_address': (0x203A20, 0x203A28), 'fill_cached': (0x203A30, 0x203A43),
        'fill_resolver': (0x203A50, 0x203AB7), 'copy_full_address': (0x203AC0, 0x203AC8),
        'copy_cached': (0x203AD0, 0x203AE3), 'copy_resolver': (0x203AF0, 0x203B59),
        'initialize_word': (INITIALIZE, 0x205A9E)})
    for op, small, medium, full, store, feature, large_mask, small_mask in (
            ('fill', 0x203A9B, 0x203A94, 0x203A20, 0x203AA6, 0x203A57, 0x203A70, 0x203A92),
            ('copy', 0x203B3D, 0x203B36, 0x203AC0, 0x203B48, 0x203AF7, 0x203B10, 0x203B34)):
        targets = {tier: rip_target(code[pc], 1) for tier, pc in (('baseline', small), ('intermediate', medium), ('full', full))}
        assert targets == TARGETS[op] and targets['intermediate'] == ROUTINES[op][0]
        assert rip_target(code[feature], 1) == FEATURES
        assert rip_target(code[ENTRIES[op]], 1) == rip_target(code[store], 0) == CACHES[op]
        assert code[large_mask].operands[1].imm == FULL_FEATURES and code[small_mask].operands[1].imm == INTERMEDIATE_FEATURES
    return ranges


def direct_calls_to_intermediate(image):
    targets = {impl['intermediate'] for impl in TARGETS.values()}
    calls = []
    for section in image.sections:
        if not section.Characteristics & 0x20000000:
            continue
        code = section.get_data()[:section.Misc_VirtualSize]
        offset = 0
        while (site := code.find(b'\xe8', offset, len(code) - 4)) >= 0:
            pc = section.VirtualAddress + site
            if pc + 5 + struct.unpack_from('<i', code, site + 1)[0] in targets:
                calls.append(pc)
            offset = site + 1
    assert not calls
    return calls


class LibraryCalls:
    def __init__(self, image, cpu=None):
        self.base = image.OPTIONAL_HEADER.ImageBase
        self.vm = vm = Uc(UC_ARCH_X86, UC_MODE_64)
        if cpu is not None:
            vm.ctl_set_cpu_model(cpu)
            vm.reg_write(x86.UC_X86_REG_CR4, vm.reg_read(x86.UC_X86_REG_CR4) | 0x600)
        vm.mem_map(self.base, image.OPTIONAL_HEADER.SizeOfImage)
        vm.mem_write(self.base, image.get_memory_mapped_image())
        vm.mem_map(STACK & -0x8000, 0x8000)
        vm.mem_write(STACK, struct.pack('<Q', DONE))
        for reg, val in zip(REGISTERS, SEEDS, strict=True):
            vm.reg_write(reg, val)
        self.locks = Counter()
        for group in image.DIRECTORY_ENTRY_IMPORT:
            if group.dll.upper() == b'KERNEL32.DLL':
                for imp in group.imports:
                    if imp.name in (b'EnterCriticalSection', b'LeaveCriticalSection'):
                        name = imp.name.decode()
                        address = DONE + (8 if name == 'EnterCriticalSection' else 16)
                        vm.mem_write(address, b'\xc3')
                        vm.mem_write(imp.address, struct.pack('<Q', address))
                        vm.hook_add(UC_HOOK_CODE, self.lock, name, begin=address, end=address)
        self.initializations = 0
        vm.hook_add(UC_HOOK_CODE, self.initialize, begin=self.base + INITIALIZE, end=self.base + INITIALIZE)
        for targets in TARGETS.values():
            for rva in targets.values():
                vm.hook_add(UC_HOOK_CODE, self.at_target, begin=self.base + rva, end=self.base + rva)

    def lock(self, vm, pc, size, name):
        self.locks[name] += 1

    def initialize(self, vm, pc, size, data):
        self.initializations += 1

    def at_target(self, vm, pc, size, data):
        vm.emu_stop()

    def put(self, rva, value):
        self.vm.mem_write(self.base + rva, struct.pack('<Q', value))

    def get(self, rva):
        return struct.unpack('<Q', self.vm.mem_read(self.base + rva, 8))[0]

    def select(self, op):
        for reg, val in zip(REGISTERS[:3], SEEDS[:3], strict=True):
            self.vm.reg_write(reg, val)
        self.vm.reg_write(x86.UC_X86_REG_RSP, STACK)
        self.vm.emu_start(self.base + ENTRIES[op], DONE, count=100_000)
        pc = self.vm.reg_read(x86.UC_X86_REG_RIP)
        assert pc == self.get(CACHES[op]) and self.vm.reg_read(x86.UC_X86_REG_RSP) == STACK
        return pc - self.base


def compare_selectors(image):
    probe = LibraryCalls(image)
    bits = [1 << i for i in range(32) if FULL_FEATURES >> i & 1]
    counts, digest = Counter(), hashlib.sha256()
    for subset in range(1 << len(bits)):
        word = sum(bit for pos, bit in enumerate(bits) if subset >> pos & 1)
        # Nonparticipating high bits exercise initialization separately from the low-word feature tests.
        word |= 1 << (32 + subset % 32)
        tier = memory_implementation(word)
        probe.put(FEATURES, word)
        for op in ENTRIES:
            probe.put(CACHES[op], 0)
            target = probe.select(op)
            assert target == TARGETS[op][tier]
            digest.update(struct.pack('<QI', word, target))
        counts[tier] += 1
    assert probe.initializations == 0
    assert tuple(probe.vm.reg_read(reg) for reg in REGISTERS) == SEEDS
    controls = []
    for first in ENTRIES:
        second = 'fill' if first == 'copy' else 'copy'
        for initial in (1, INTERMEDIATE_FEATURES, FULL_FEATURES):
            for updated in (0, 1, INTERMEDIATE_FEATURES, FULL_FEATURES):
                for addr in CACHES.values():
                    probe.put(addr, 0)
                probe.put(FEATURES, initial)
                picked = probe.select(first)
                assert probe.get(CACHES[second]) == 0
                probe.put(FEATURES, updated)
                assert probe.select(first) == picked == TARGETS[first][memory_implementation(initial)]
                assert probe.get(FEATURES) == updated and probe.initializations == 0
                if updated:
                    assert probe.select(second) == TARGETS[second][memory_implementation(updated)]
                    assert probe.select(first) == picked
                controls.append(dict(first=first, initial=initial, updated=updated, target=picked))
    return dict(initialized_subsets=sum(counts.values()), selections=2 * sum(counts.values()), per_operation=dict(counts),
                selection_sha256=digest.hexdigest(), warm_controls=controls)


def cold_models(image):
    results = []
    for model in ('QEMU64', 'NEHALEM', 'HASWELL', 'SKYLAKE_CLIENT'):
        probe = LibraryCalls(image, getattr(x86, 'UC_CPU_X86_' + model))
        assert probe.get(FEATURES) == 0 and memory_implementation(0) is None
        fill = probe.select('fill')
        word = probe.get(FEATURES)
        copy = probe.select('copy')
        tier = memory_implementation(word)
        assert word and (fill, copy) == (TARGETS['fill'][tier], TARGETS['copy'][tier])
        assert probe.initializations == 1 and probe.locks['EnterCriticalSection'] == probe.locks['LeaveCriticalSection'] > 0
        assert tuple(probe.vm.reg_read(reg) for reg in REGISTERS) == SEEDS
        results.append(dict(virtual_cpu=model, feature_word=word, tier=tier, initializations=probe.initializations,
                            lock_calls=dict(probe.locks), fill=fill, copy=copy))
    return results


def hardware(image, directory):
    # Ordinary linked test sections retain the private PE addresses used by these six arithmetic routines and tables.
    base = image.OPTIONAL_HEADER.ImageBase
    mapped = image.get_memory_mapped_image()
    blocks = {'dispatch': (0x203A20, 0x204C18), 'widecopy': (0x206890, 0x208099),
              'mid': (ROUTINES['fill'][0], ROUTINES['copy'][1]), 'copy': (0x172C750, 0x172CDCD),
              'fill': (0x172CDF0, 0x172D188), 'limits': (FILL_LIMIT, 0x21F1290), 'crt_limits': (0x215BE80, 0x215BE98),
              'crt_tables': (0x1ECF7C0, 0x1ECF91C), 'crt_flags': (0x2211194, 0x2211198),
              'cache': (CACHES['fill'], MODE + 4), 'tables': (0x2369200, 0x236A400)}
    names = [('dispatch', 'packaged_fill', ENTRIES['fill']), ('dispatch', 'packaged_copy', ENTRIES['copy']),
             ('cache', 'feature_word', FEATURES), ('cache', 'fill_cache', CACHES['fill']), ('cache', 'copy_cache', CACHES['copy'])]
    asm, link = [], []
    for name, (begin, end) in blocks.items():
        flags = 'ax' if name in ('dispatch', 'widecopy', 'mid', 'copy', 'fill') else 'aw' if name == 'cache' else 'a'
        section = '.dispatch_' + name
        blob = directory / (name + '.bin')
        blob.write_bytes(mapped[begin:end])
        asm.extend([f'.section {section},"{flags}",@progbits', f'.L{name}:', f'.incbin "{blob.name}"'])
        link.append(f'-Wl,--section-start={section}={base + begin:#x}')
    for name, symbol, rva in names:
        asm.extend([f'.globl {symbol}', f'.set {symbol}, .L{name}+{rva - blocks[name][0]}'])
    asm.append('.section .note.GNU-stack,"",@progbits')
    (directory / 'memory.S').write_text('\n'.join(asm) + '\n')
    source = Path(__file__).with_name('check_memory_dispatch.c').resolve()
    target = directory / 'verify-memory'
    subprocess.run(['cc', '-std=c11', '-O2', '-mcmodel=large', '-fno-pie', '-no-pie', source, 'memory.S', *link, '-o', target],
                   cwd=directory, check=True)
    lines = subprocess.check_output([target], cwd=directory, text=True).splitlines()
    results = []
    for tier, line in zip(('baseline', 'intermediate', 'full'), lines, strict=True):
        raw_fill, raw_copy, count = line.split()
        assert int(raw_fill, 16) == base + TARGETS['fill'][tier] and int(raw_copy, 16) == base + TARGETS['copy'][tier]
        results.append(dict(tier=tier, fill=int(count), copy=int(count)))
    return results


def audit(dll, directory):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference SHA-256')
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    return dict(sha256=REFERENCE_SHA256, ranges=observe(dll, image), targets=TARGETS, masks=[INTERMEDIATE_FEATURES, FULL_FEATURES],
                direct_calls_to_intermediate=direct_calls_to_intermediate(image),
                selectors=compare_selectors(image), cold_initialization=cold_models(image), hardware=hardware(image, directory),
                scope=['internal Intel DLL memory functions reached from its cached library entries',
                       'native CPU initialization on Unicorn virtual CPUs using single-threaded critical-section callbacks',
                       'nonoverlapping copy and byte fill tested on x86-64 hardware'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        args.out.write_text(json.dumps(audit(args.dll, Path(tmp)), indent=2) + '\n')
