"""Follow Intel's hot-thread selection into affinity assignment across consecutive cycles."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x

from ibot.reference.hot_thread_affinity import choose_identity_mask, configured_pins, legacy_affinity_request
from ibot.reference.hot_thread_sampling import (
    CpuTimes, CpuTotals, hot_thread_candidates, ranked_thread_shares, sampling_decision,
)
from .audit_intel_compiler_application_presets import policy_inputs
from .audit_intel_hot_thread_affinity import (
    AFFINITY_OPTION, ASSIGN, ASSIGNED, AUTOMATIC, CONFIGURE, DUAL_OPTION, EXCLUSIVE_OPTION, IDENTITIES,
    IDENTITY_OPTION, LEGACY_API, OPEN, OPTIONS, PERFORMANCE, PINNED, PROCESS, SEATS, THREADS,
)
from .audit_intel_hot_thread_sampling import HOT_SET_READY, PROCESS_HANDLE, READ_CPU_TIMES, RETURN, SamplingProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .zlib_workload import MODULE, MODULE_SHA256


PROCESS_AFFINITY_READY = 0x10BA65
CONTROLLER_INITIALIZER = 0x110F60
SNAPSHOT_THREADS = 0x5F000
ASSIGNMENT_DONE = 0x1154C0
RANGES = {
    'controller_initializer': (CONTROLLER_INITIALIZER, 0x11108E),
    'configured_affinity_and_process_mask': (CONFIGURE, PROCESS_AFFINITY_READY),
    'collect_thread_handles': (SNAPSHOT_THREADS, 0x5F2A6),
    'handoff_to_identity_map': (HOT_SET_READY, 0x1140C8),
    'assign_identity': (ASSIGN, ASSIGNED),
    'publish_activity_and_request_affinity': (0x114DE0, ASSIGNMENT_DONE),
    'promote_candidate_set': (ASSIGNMENT_DONE, 0x11550C),
    'release_handles_and_resample': (0x1157C8, 0x11581C),
}
WINDOWS_IMPORTS = {
    'GetCurrentProcessId': 0x1FC9FB8, 'GetCurrentThreadId': 0x1FC9FC8, 'GetProcessAffinityMask': 0x1FCA0C0,
    'OpenThread': OPEN, 'QueryPerformanceCounter': 0x1FCA2E8, 'QueryPerformanceFrequency': 0x1FCA2F0,
    'PssCaptureSnapshot': 0x1FCA2C0, 'PssFreeSnapshot': 0x1FCA2C8, 'PssWalkMarkerCreate': 0x1FCA2D0,
    'PssWalkMarkerFree': 0x1FCA2D8, 'PssWalkSnapshot': 0x1FCA2E0, 'SetThreadAffinityMask': 0x1FCA3E0,
}
APPLICATION = r'C:\Games\FarCry6.ExE'
PIN_REQUEST, PROCESS_MASK = 0x3C, 0xFF
PROCESS_ID, CONTROLLER_ID = 0x501, 0x502
SNAPSHOT, WALK_MARKER = 0x510, 0x511
COUNTER_FREQUENCY = 10_000_000
ACCESS_SAMPLE, ACCESS_AFFINITY = 0x4A, 0x60
CYCLES = (
    (100, ((41, 11), (52, 7), (51, 13), (17, 5), (61, 12), (71, 0), (72, None), (73, 16), (83, 6))),
    (200, ((41, 12), (52, 8), (51, 27), (17, 30), (61, 25), (71, 0), (72, None), (73, 36), (83, 7))),
    (300, ((41, 44), (52, 9), (51, 27), (17, 40), (61, 42), (71, 0), (72, None), (73, 56), (83, 8))),
)


class ControllerProbe(SamplingProbe):
    def __init__(self, image, source, raw):
        super().__init__(image, source, raw)
        imports = {entry.name.decode(): entry.address - self.base for library in image.DIRECTORY_ENTRY_IMPORT
                   for entry in library.imports if entry.name}
        assert all(imports[name] == rva for name, rva in WINDOWS_IMPORTS.items())
        for i, (name, slot) in enumerate(WINDOWS_IMPORTS.items()):
            stub = RETURN + 0xA28 + 8 * i
            self.put(self.base + slot, 'Q', stub)
            self.stub(stub, name)
        self.call(CONTROLLER_INITIALIZER)
        assert self.get(self.base + LEGACY_API, 'Q') == self.get(self.base + WINDOWS_IMPORTS['SetThreadAffinityMask'], 'Q')
        self.counter = 0

    def stub(self, address, name):
        self.vm.mem_write(address, b'\xc3')
        self.vm.hook_add(UC_HOOK_CODE, self.windows_service, name, begin=address, end=address)

    def windows_service(self, vm, pc, size, name):
        first, second, third, fourth = (vm.reg_read(reg) for reg in (x.UC_X86_REG_RCX, x.UC_X86_REG_RDX,
                                                                   x.UC_X86_REG_R8, x.UC_X86_REG_R9))
        result = 1
        if name == 'GetCurrentThreadId':
            result = CONTROLLER_ID
        elif name == 'GetCurrentProcessId':
            result = PROCESS_ID
        elif name == 'GetProcessAffinityMask':
            assert first == PROCESS_HANDLE
            self.put(second, 'Q', PROCESS_MASK)
            self.put(third, 'Q', PROCESS_MASK)
        elif name == 'QueryPerformanceFrequency':
            self.put(first, 'Q', COUNTER_FREQUENCY)
        elif name == 'QueryPerformanceCounter':
            self.counter += 10 * COUNTER_FREQUENCY
            self.put(first, 'Q', self.counter)
        elif name == 'PssCaptureSnapshot':
            assert (first, second, third) == (PROCESS_HANDLE, 0x180, 0)
            self.put(fourth, 'Q', SNAPSHOT)
            result = 0
        elif name == 'PssWalkMarkerCreate':
            assert not first
            self.put(second, 'Q', WALK_MARKER)
            self.walked = iter(self.timing)
            result = 0
        elif name == 'PssWalkSnapshot':
            assert (first, second, third) == (SNAPSHOT, 3, WALK_MARKER)
            assert self.get(vm.reg_read(x.UC_X86_REG_RSP) + 0x28, 'I') == (0x78,)
            thread_id = next(self.walked, None)
            if thread_id is not None:
                self.put(fourth, 'I12x2I96x', 0x103, PROCESS_ID, thread_id)
            result = 0 if thread_id is not None else 259
        elif name == 'PssWalkMarkerFree':
            assert first == WALK_MARKER
            result = 0
        elif name == 'PssFreeSnapshot':
            assert (first, second) == (PROCESS_HANDLE, SNAPSHOT)
            result = 0
        elif name == 'OpenThread':
            assert not second and third in self.timing and first in (ACCESS_SAMPLE, ACCESS_AFFINITY)
            result = (first << 16) | third
            if first == ACCESS_SAMPLE:
                self.threads[result] = third, self.timing[third]
            else:
                self.opened.append(third)
                self.affinity_handles[result] = third
        elif name == 'SetThreadAffinityMask':
            self.requests.append((self.affinity_handles[first], second))
        elif name == 'CloseHandle' and first in self.affinity_handles:
            self.affinity_handles.pop(first)
        else:
            return super().windows_service(vm, pc, size, name)
        vm.reg_write(x.UC_X86_REG_RAX, result)

    def configure(self, image):
        startup = self.activate(image, APPLICATION, policy_inputs())
        assert startup['callback_rva'] == 0x89C00 and startup['settings']['HotThreadThreshold'] == 12
        options, = self.get(self.base + OPTIONS, 'Q')
        affinity, = self.get(options + AFFINITY_OPTION, 'Q')
        original, = self.get(affinity + 0x30, 'I')
        identity, dual, exclusive = (self.get(self.get(options + slot, 'Q')[0] + 0x30, 'B')[0]
                                     for slot in (IDENTITY_OPTION, DUAL_OPTION, EXCLUSIVE_OPTION))
        assert (original, identity, dual, exclusive) == (0, 1, 0, 1)
        self.put(affinity + 0x30, 'I', PIN_REQUEST)
        worker = self.vm.context_save()
        self.vm.reg_write(x.UC_X86_REG_RAX, options)
        self.stop_at(CONFIGURE, PROCESS_AFFINITY_READY)
        self.vm.context_restore(worker)
        self.pins = configured_pins(PIN_REQUEST, bool(dual))
        assert self.pins.enabled
        assert self.get(self.base + PINNED, 'Q') == (self.pins.mask,)
        assert self.get(self.base + PROCESS, 'Q') == (PROCESS_MASK,)
        assert self.get(self.base + SEATS, 'I') == (self.pins.seat_limit,) == (startup['native_policy']['seat_limit'],)
        assert self.get(self.base + AUTOMATIC, 'B') == (self.pins.automatic,)
        assert self.get(self.base + PERFORMANCE, 'Q') == (0,)
        assert not self.identity_masks() and not self.tree_rows(self.base + THREADS, 0x1C, 'I')
        return startup | dict(identity_map=bool(identity), dual_core=bool(dual), exclusive_cores=bool(exclusive),
                              preset_affinity=original, fixture_affinity=PIN_REQUEST, process_mask=PROCESS_MASK,
                              active_mask=self.pins.mask, automatic=self.pins.automatic)

    def tree_rows(self, address, value_offset, fmt):
        head, count = self.get(address, '2Q')

        def inorder(node):
            if node == head:
                return ()
            left, _, right = self.get(node, '3Q')
            return (*inorder(left), self.get(node + value_offset, fmt), *inorder(right))

        rows = inorder(self.get(head + 8, 'Q')[0])
        assert len(rows) == count
        return rows

    def identity_masks(self):
        return dict(self.tree_rows(self.base + IDENTITIES, 0x20, 'I4xQ'))

    def cycle(self, process_time, system_time, samples, policy, prior_masks, warmup):
        self.process_time, self.system_time = process_time, system_time
        self.timing = dict(samples)
        self.threads, self.affinity_handles = {}, {}
        self.opened, self.requests = [], []
        assert self.identity_masks() == prior_masks
        self.stop_at(READ_CPU_TIMES, HOT_SET_READY)
        assert tuple(self.threads.values()) == samples
        native_selected = tuple(tid for tid, in self.tree_rows(self.frame + 0xB0, 0x1C, 'I'))
        start, end = self.get(self.frame + 0xE0, '2Q')
        native_ranked = tuple(self.get(address, 'I4xd') for address in range(start, end, 16))
        selected = hot_thread_candidates(samples, process_time, threshold_percent=policy['settings']['HotThreadThreshold'],
                                         seat_limit=self.pins.seat_limit)
        ranked = ranked_thread_shares(samples, process_time)
        assert native_selected == selected and native_ranked == ranked
        system_total, process_total = self.get(self.frame + 0xA0, '2Q')
        observed_activity = self.get(self.frame + 0x84, 'I')[0], self.get(self.frame + 0x78, 'I')[0]
        assert (system_total, process_total) == (warmup.baseline.system, warmup.baseline.process)
        assert observed_activity == (warmup.checked, warmup.consecutive_cold) and warmup.action == 'sample'

        # Resume from the set Intel just built, in the same frame and with native tree ownership.
        self.stop_at(HOT_SET_READY, ASSIGNMENT_DONE)
        masks = {tid: mask for tid, mask in prior_masks.items() if tid in selected}
        for tid in selected:
            masks[tid] = choose_identity_mask(tid, self.pins.mask, masks, policy['dual_core'])
        assert self.identity_masks() == masks
        expected_active = tuple((tid, tid, 1, 1) for tid in selected)
        assert self.tree_rows(self.base + THREADS, 0x1C, '2IBB') == expected_active
        unselected = tuple(tid for tid, _ in ranked if tid not in masks)
        expected_order = selected + unselected
        expected_requests = [(tid, legacy_affinity_request(0, PROCESS_MASK, self.pins.mask, 0,
                                                           active=tid in masks, exclusive=policy['exclusive_cores'],
                                                           thread_id=tid, identities=masks))
                             for tid in expected_order]
        assert self.opened == list(expected_order) and self.requests == expected_requests and not self.affinity_handles

        # Complete native set promotion, sample-buffer release and the next sampling wakeup.
        self.stop_at(ASSIGNMENT_DONE, READ_CPU_TIMES)
        assert not self.locked
        assert tuple(tid for tid, in self.tree_rows(self.frame + 0x68, 0x1C, 'I')) == selected
        return dict(process=process_time, system=system_time, samples=samples, ranked=native_ranked,
                    selected=native_selected, prior_identity_masks=sorted(prior_masks.items()),
                    identity_masks=sorted(masks.items()), affinity_requests=self.requests,
                    completed_activity_checks=warmup.checked), masks


def times(total):
    return CpuTimes(total // 3, total - total // 3) if total is not None else None


def audit(dll, library):
    raw = library.read_bytes()
    assert sha256(dll.read_bytes()).hexdigest() == REFERENCE_SHA256 and sha256(raw).hexdigest() == MODULE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    instructions, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert rip_target(instructions[0x110F7A], 0) == LEGACY_API
    assert rip_target(instructions[0x5F0FB], 0) == OPEN
    assert rip_target(instructions[0x1140A1], 1) == IDENTITIES
    assert instructions[0x115081].operands[0].imm == 0x112480
    assert rip_target(instructions[0x114EDE], 0) == LEGACY_API
    probe = ControllerProbe(image, pefile.PE(data=raw, fast_load=True), raw)
    policy = probe.configure(image)
    cycles, masks = [], {}
    baseline, checked, cold = CpuTotals(0, 0), 0, 0
    for index, (process_total, rows) in enumerate(CYCLES, 1):
        process, system = times(process_total), times(index * 1000)
        samples = tuple((tid, times(total)) for tid, total in rows)
        warmup = sampling_decision(CpuTotals(process.total, system.total), baseline, checked, cold)
        cycle, masks = probe.cycle(process, system, samples, policy, masks, warmup)
        cycles.append(cycle)
        baseline, checked, cold = warmup.baseline, warmup.checked, warmup.consecutive_cold
    assert [cycle['identity_masks'] for cycle in cycles] == [
        [(51, 4), (61, 8), (73, 16)], [(17, 32), (51, 4), (61, 8), (73, 16)],
        [(17, 32), (41, 4), (61, 8), (73, 16)],
    ]
    return dict(sha256=REFERENCE_SHA256, source_module_sha256=MODULE_SHA256, ranges=ranges, startup=policy,
                native_sites=dict(enumerate_threads=SNAPSHOT_THREADS, sample=READ_CPU_TIMES, hot_set=HOT_SET_READY,
                                  affinity_requests_complete=ASSIGNMENT_DONE),
                fixture=dict(topology='Synthetic process mask and empty CPU-set and logical-processor replies',
                             input='Synthetic Windows clock, snapshots, and kernel/user FILETIMEs',
                             affinity='Affinity arguments recorded at SetThreadAffinityMask with synthetic handles',
                             recurrence='The native worker promotes its selected set and resumes in the same frame'),
                matches_portable=['thread scores', 'hot-set membership', 'identity masks', 'affinity request sequence'],
                cycles=cycles)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / MODULE_SHA256[:16] / MODULE
    args.out.write_text(json.dumps(audit(args.dll, library), indent=2) + '\n')
