"""Replay the original memory feature initializer with measured CPUID and OS extended-state inputs."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import random
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_INSN
from unicorn import x86_const as x86

from ibot.reference.memory_dispatch import FULL_FEATURES, cpuid_memory_features, initialized_memory_tier
from .audit_intel_memory_dispatch import FEATURES, LibraryCalls, TARGETS
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges


SNAPSHOT = Path(__file__).with_name('fixtures') / 'xeon-8573c-memory-cpuid.json'
CPUID_REGS = (x86.UC_X86_REG_EAX, x86.UC_X86_REG_EBX, x86.UC_X86_REG_ECX, x86.UC_X86_REG_EDX)
XGETBV = 0x205517
# Each source identifies a captured CPUID register, or XCR0 when leaf is None.
EDX1 = (1, 0, 3)
ECX1 = (1, 0, 2)
EBX7 = (7, 0, 1)
EXT_ECX = (0x80000001, 0, 2)
XSTATE = (None, 0, 0)
GROUPS = {
    'legacy_and_scalar': [(EDX1, b) for b in (0, 15, 23, 24, 25, 26)] + [(ECX1, b) for b in (0, 9, 19, 20, 22, 23)],
    'avx_and_os_state': [(ECX1, b) for b in (12, 27, 28, 29)] + [(EBX7, 5), (XSTATE, 1), (XSTATE, 2)],
    'bmi_and_lzcnt': [(EBX7, 3), (EBX7, 8), (EXT_ECX, 5)],
}


class FeatureInitialization(LibraryCalls):
    def __init__(self, image, snapshot):
        super().__init__(image, x86.UC_CPU_X86_HASWELL)
        self.captured = {(leaf, sub): tuple(regs) for leaf, sub, *regs in snapshot['leaves']}
        self.captured_xcr0 = snapshot['xcr0']
        self.writable = [(self.base + s.VirtualAddress, bytes(self.vm.mem_read(self.base + s.VirtualAddress, s.Misc_VirtualSize)))
                         for s in image.sections if s.Characteristics & 0x80000000]
        self.initial = self.vm.context_save()
        self.vm.hook_add(UC_HOOK_INSN, self.cpuid, None, 1, 0, x86.UC_X86_INS_CPUID)
        self.vm.hook_add(UC_HOOK_CODE, self.xgetbv, begin=self.base + XGETBV, end=self.base + XGETBV)

    def cpuid(self, vm, data):
        leaf = vm.reg_read(CPUID_REGS[0])
        sub = vm.reg_read(CPUID_REGS[2]) if leaf == 7 else 0
        self.queries.append((leaf, sub))
        for reg, value in zip(CPUID_REGS, self.leaves[leaf, sub], strict=True):
            vm.reg_write(reg, value)
        return 1

    def xgetbv(self, vm, pc, size, data):
        assert vm.reg_read(CPUID_REGS[2]) == 0
        self.xgetbv_calls += 1
        vm.reg_write(CPUID_REGS[0], self.xcr0 & 0xFFFFFFFF)
        vm.reg_write(CPUID_REGS[3], self.xcr0 >> 32)
        vm.reg_write(x86.UC_X86_REG_RIP, pc + size)

    def run(self, changes):
        for addr, content in self.writable:
            self.vm.mem_write(addr, content)
        self.vm.context_restore(self.initial)
        self.leaves = {k: list(v) for k, v in self.captured.items()}
        self.xcr0 = self.captured_xcr0
        self.xgetbv_calls, self.queries, self.initializations = 0, [], 0
        self.locks.clear()
        for (leaf, sub, reg), mask in changes.items():
            if leaf is None:
                self.xcr0 ^= mask
            else:
                self.leaves[leaf, sub][reg] ^= mask
        fill, copy = self.select('fill'), self.select('copy')
        word = self.get(FEATURES)
        ecx1, edx1 = self.leaves[1, 0][2:]
        predicted = cpuid_memory_features(ecx1, edx1, self.leaves[7, 0][1], self.leaves[0x80000001, 0][2], self.xcr0)
        assert predicted == word & FULL_FEATURES, (changes, hex(predicted), hex(word & FULL_FEATURES))
        tier = initialized_memory_tier(predicted)
        assert (fill, copy) == (TARGETS['fill'][tier], TARGETS['copy'][tier])
        assert self.initializations == 1 and self.locks['EnterCriticalSection'] == self.locks['LeaveCriticalSection'] == 1
        return dict(word=word, dispatch_bits=predicted, tier=tier, xgetbv_calls=self.xgetbv_calls)


def toggles(fields):
    result = {}
    for key, bit in fields:
        result[key] = result.get(key, 0) ^ (1 << bit)
    return result


def audit(dll):
    if hashlib.sha256(dll.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise ValueError('Unexpected Intel reference SHA-256')
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    source, ranges = observe_instruction_ranges(dll, image, {'collect_cpu_features': (0x204C20, 0x205A8A)})
    assert source[XGETBV].mnemonic == 'xgetbv' and sum(i.mnemonic == 'cpuid' for i in source.values()) == 10
    snapshot = json.loads(SNAPSHOT.read_bytes())
    probe = FeatureInitialization(image, snapshot)
    measured = probe.run({})
    calls = probe.queries.copy()
    digest, counts, examples = hashlib.sha256(), Counter(), []

    def check(changes):
        observed = probe.run(changes)
        counts[observed['tier']] += 1
        digest.update(struct.pack('<QQI', observed['word'], observed['dispatch_bits'], observed['xgetbv_calls']))
        return observed

    for key in [(1, 0, 2), (1, 0, 3), *((7, 0, idx) for idx in (1, 2, 3)), *((7, 1, idx) for idx in range(4)),
                (0x80000001, 0, 2), (0x80000001, 0, 3), (0x80000008, 0, 1), XSTATE]:
        for bit in range(64 if key == XSTATE else 32):
            result = check({key: 1 << bit})
            if measured['dispatch_bits'] != result['dispatch_bits']:
                examples.append(dict(register=key, toggle_bit=bit, changed_dispatch_bits=measured['dispatch_bits'] ^ result['dispatch_bits'], **result))
    groups = {}
    for name, fields in GROUPS.items():
        groups[name] = 1 << len(fields)
        for bits in product((False, True), repeat=len(fields)):
            check(toggles(field for field, changed in zip(fields, bits, strict=True) if changed))
    fields = [field for group in GROUPS.values() for field in group]
    randomizer = random.Random(581)
    mixed = 1024
    for _ in range(mixed):
        check(toggles(field for field in fields if randomizer.getrandbits(1)))
    return dict(sha256=REFERENCE_SHA256, ranges=ranges, snapshot_sha256=hashlib.sha256(SNAPSHOT.read_bytes()).hexdigest(),
                snapshot=snapshot, observed=measured, queried=calls, first_order_changes=examples, groups=groups,
                mixed=mixed, verified_controls=sum(counts.values()), by_tier=dict(counts), result_sha256=digest.hexdigest(),
                scope=['measured CPUID and XCR0 of the workspace Intel Xeon, replayed with its vendor, signature and leaf availability',
                       'only feature bits used by the two internal memory dispatchers modeled',
                       'both original cached targets checked after each cold CPUID replay'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dll', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + '\n')
