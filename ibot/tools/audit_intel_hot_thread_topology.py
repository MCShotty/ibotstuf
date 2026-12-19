"""Run Intel's topology discovery on synthetic Windows CPU-set and processor-core records."""

import argparse
import gc
from hashlib import sha256
import json
from pathlib import Path
import struct

import pefile
from unicorn import x86_const as x

from ibot.reference.hot_thread_topology import (
    CpuSet, ProcessorCore, ProcessorTopology, automatic_processor_mask, placement_words, processor_topology,
)
from .audit_intel_hot_thread_sampling import PIN_GATE, PROCESS_HANDLE, SamplingProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_native_decode import STACK
from .zlib_workload import MODULE, MODULE_SHA256


CPU_SETS = 'GetSystemCpuSetInformation'
LOGICAL = 'GetLogicalProcessorInformationEx'
READY = 0x10B807
VECTOR, HIGH, LOW = 0x2251F50, 0x2251F68, 0x2251F70
CHOOSE, ENTROPY, DRAW = 0x111670, 0x170B5CC, 0x1119B0
RANGES = {
    'query_cpu_sets_and_collect_records': (0x10B49F, 0x10B656),
    'fall_back_to_processor_relationships': (0x10B656, READY),
    'append_topology_record': (0x111440, 0x111488),
    'eligible_processor_count_and_fallback': (0x111837, 0x11185C),
    'bounded_draw_and_shuffle_swap': (0x111C50, 0x111CE8),
    'seed_generator': (0x111E93, 0x111ED1),
}


def cpu_set_record(row, *, size=32, record_type=0):
    raw = bytearray(size)
    struct.pack_into('<II', raw, 0, size, record_type)
    struct.pack_into('<HBB', raw, 12, row.group, row.logical_processor, row.core)
    raw[18] = row.efficiency_class
    return raw


def core_record(row, *, relationship=0, second_mask=None):
    masks = [(row.mask, row.group)]
    if second_mask is not None:
        masks.append(second_mask)
    size = 32 + 16 * len(masks)
    raw = bytearray(size)
    struct.pack_into('<II', raw, 0, relationship, size)
    raw[9] = row.efficiency_class
    struct.pack_into('<H', raw, 30, len(masks))
    for index, mask in enumerate(masks):
        struct.pack_into('<QH', raw, 32 + 16 * index, *mask)
    return raw


class TopologyProbe(SamplingProbe):
    def windows_service(self, vm, pc, size, name):
        if name not in (CPU_SETS, LOGICAL):
            return super().windows_service(vm, pc, size, name)
        arg1, arg2, length, process, sp = (vm.reg_read(reg) for reg in (
            x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8, x.UC_X86_REG_R9, x.UC_X86_REG_RSP))
        response, success = self.responses[name]
        if name == CPU_SETS:
            buffer, capacity = arg1, arg2
            assert process == PROCESS_HANDLE and self.get(sp + 0x28, 'I') == (0,)
        else:
            assert arg1 == 0xffff
            buffer = arg2
            capacity, = self.get(length, 'I')
        if buffer:
            assert capacity >= len(response)
            if success and response:
                vm.mem_write(buffer, response)
        self.put(length, 'I', len(response))
        self.queries.append((name, 'data' if buffer else 'size'))
        vm.reg_write(x.UC_X86_REG_RAX, int(bool(buffer) and success))

    def collect(self, cpu, processor, cpu_ok):
        self.queries = []
        self.responses = {CPU_SETS: (cpu, cpu_ok), LOGICAL: (processor, True)}
        self.settings()
        self.vm.reg_write(x.UC_X86_REG_RSP, STACK + 0xD008)
        self.vm.reg_write(x.UC_X86_REG_RBP, STACK + 0xD080)
        assert self.get(self.base + VECTOR, '3Q') == (0, 0, 0)
        assert self.get(self.base + HIGH, '2Q') == (0, 0)
        self.run(PIN_GATE, READY)
        start, end, capacity = self.get(self.base + VECTOR, '3Q')
        assert start <= end <= capacity and (end - start) % 12 == 0
        rows = tuple(CpuSet(*self.get(pc, 'IIBxH')) for pc in range(start, end, 12))
        high, low = self.get(self.base + HIGH, '2Q')
        return ProcessorTopology(rows, high, low)


def checked_masks(probe, high, seed, seats, *, force_rejection=False):
    produced, consumed = [], []
    seeds = []
    replacements = {1: 0xffffffff, 2: 1} if force_rejection else {}

    def observe(vm, pc, size, site):
        if site == ENTROPY:
            probe.put(vm.reg_read(x.UC_X86_REG_RCX), 'I', seed)
            sp = vm.reg_read(x.UC_X86_REG_RSP)
            caller, = probe.get(sp, 'Q')
            vm.reg_write(x.UC_X86_REG_RAX, 0)
            vm.reg_write(x.UC_X86_REG_RSP, sp + 8)
            vm.reg_write(x.UC_X86_REG_RIP, caller)
            seeds.append(seed)
        else:
            index = len(produced)
            produced.append(vm.reg_read(x.UC_X86_REG_EDX))
            if index in replacements:
                vm.reg_write(x.UC_X86_REG_EDX, replacements[index])

    def words():
        for value in placement_words(seed):
            index = len(consumed)
            consumed.append(value)
            yield replacements.get(index, value)

    hooks = probe.watch((ENTROPY, DRAW), observe)
    stream = words()
    results = []
    try:
        for seat_limit in seats:
            before = len(produced)
            mask = probe.call(CHOOSE, seat_limit)
            assert mask == automatic_processor_mask(high, seat_limit, stream) and produced == consumed
            results.append(dict(seats=seat_limit, mask=hex(mask), draws=len(produced) - before))
    finally:
        for hook in hooks:
            probe.vm.hook_del(hook)
    assert len(seeds) == int(any(limit <= (high & ~3).bit_count() for limit in seats))
    if force_rejection:
        assert results[0]['draws'] == (high & ~3).bit_count()
    return dict(seed=seed, entropy_requests=len(seeds), supplied_draw_overrides=replacements,
                native_word_count=len(produced), first_words=produced[:4],
                native_words_sha256=sha256(struct.pack(f'<{len(produced)}I', *produced)).hexdigest(), choices=results)


def audit(dll, module_path):
    assert sha256(dll.read_bytes()).hexdigest() == REFERENCE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    module = module_path.read_bytes()
    assert sha256(module).hexdigest() == MODULE_SHA256
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert rip_target(code[0x10B5F2], 0) == rip_target(code[0x10B7C3], 0) == HIGH
    assert rip_target(code[0x10B581], 0) == rip_target(code[0x10B751], 0) == LOW
    assert rip_target(code[0x111850], 1) == HIGH and code[0x111E93].op_str == '0x3b46b4'

    mixed = (CpuSet(5, 1, 7, 0), CpuSet(0, 2, 0, 3), CpuSet(5, 4, 0, 3), CpuSet(63, 1, 1, 1))
    cores = (ProcessorCore(3, 1, 0b1010), ProcessorCore(0, 0, 0b10101), ProcessorCore(1, 3, 1 << 63))
    hybrid = tuple(CpuSet(i, i // 2 if i < 16 else i - 8, int(i < 16), 0) for i in range(32))
    grouped = tuple(CpuSet(bit, bit, int((bit + group) % 2 == 0), group)
                    for group in range(3) for bit in range(64))
    items = (
        ('empty', (), (), True, False),
        ('mixed_and_multiple_groups', mixed, cores, True, False),
        ('all_class_zero', (CpuSet(2, 1, 0, 0),), cores, True, False),
        ('eight_paired_and_sixteen_single', hybrid, cores, True, False),
        ('three_full_processor_groups', grouped, (), True, False),
        ('rejected_shuffle_draw', hybrid, (), True, False),
        ('sparse_core_masks', (), cores, True, False),
        ('cpu_set_data_query_failed', mixed, cores, False, False),
        ('ignored_cpu_record_type', (), cores, True, True),
        ('only_ignored_records', (), (), True, True),
    )
    cases = {}
    for name, cpu_rows, core_rows, cpu_ok, ignored in items:
        sets = b''.join(cpu_set_record(row, size=32 if i % 2 else 40) for i, row in enumerate(cpu_rows))
        relationships = b''.join(core_record(row, second_mask=(0x40, 5) if i == 1 else None)
                                 for i, row in enumerate(core_rows))
        if ignored:
            sets += cpu_set_record(CpuSet(45, 7, 1, 0), record_type=1)
            relationships += core_record(ProcessorCore(1, 0, 0x40), relationship=1)
        probe = TopologyProbe(image, pefile.PE(data=module, fast_load=True), module)
        observed = probe.collect(sets, relationships, cpu_ok)
        predicted = processor_topology(cpu_rows if cpu_ok else (), core_rows)
        assert observed == predicted, (name, observed, predicted)
        used_fallback = (LOGICAL, 'size') in probe.queries
        assert used_fallback == (not cpu_rows or not cpu_ok)
        cases[name] = dict(cpu_sets=cpu_rows, core_relationships=core_rows, cpu_set_query_success=cpu_ok,
                           includes_ignored_record_types=ignored, queries=probe.queries, used_fallback=used_fallback,
                           records=observed.records, nonzero_class_mask=hex(observed.nonzero_class_mask),
                           zero_class_mask=hex(observed.zero_class_mask))
        if name == 'eight_paired_and_sixteen_single':
            mask_runs = checked_masks(probe, observed.nonzero_class_mask, 5489, (4, 1, 14, 15) + (4,) * 49)
            assert mask_runs['native_word_count'] > 624
        elif name == 'rejected_shuffle_draw':
            mask_runs = checked_masks(probe, observed.nonzero_class_mask, 0, (4,), force_rejection=True)
        else:
            mask_runs = checked_masks(probe, observed.nonzero_class_mask, 7, (4, 1, 0))
        cases[name]['automatic_selection'] = mask_runs
        del probe
        gc.collect()
    return dict(dll_sha256=REFERENCE_SHA256, ranges=ranges, cases=cases,
                scope='The initialized runtime enumerates supplied Windows records in emulation. Its automatic mask '
                      'chooser uses the discovered nonzero-class mask. Entropy is supplied and thread assignment is separate.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    source = args.module or args.dll.resolve().parent.parent / MODULE_SHA256[:16] / MODULE
    args.out.write_text(json.dumps(audit(args.dll, source), indent=2) + '\n')
