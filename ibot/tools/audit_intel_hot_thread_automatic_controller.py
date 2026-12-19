"""Replay the default Intel hot-thread controller on a synthetic hybrid CPU."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

import pefile
from unicorn import x86_const as x

from ibot.reference.application_presets import process_preset
from ibot.reference.hot_thread_affinity import automatic_thread_placement, configured_pins
from ibot.reference.hot_thread_sampling import (
    CPU_IDLE_SHARE, DEFAULT_HOT_THREAD_THRESHOLD, CpuTotals, hot_thread_candidates, ranked_thread_shares,
    sampling_decision,
)
from ibot.reference.hot_thread_topology import (
    CpuSet, ProcessorTopology, placement_words, processor_topology,
)
from .audit_intel_compiler_application_presets import policy_inputs
from .audit_intel_hot_thread_affinity import (
    AFFINITY_OPTION, AUTOMATIC, DUAL_OPTION, EXCLUSIVE_OPTION, IDENTITY_OPTION, LEGACY_API, OPTIONS, PINNED,
    PROCESS, SEATS, THREADS,
)
from .audit_intel_hot_thread_controller import ASSIGNMENT_DONE, CYCLES, PROCESS_AFFINITY_READY, ControllerProbe, times
from .audit_intel_hot_thread_sampling import (
    HOT_SET_READY, PIN_GATE, PROCESS_HANDLE, READ_CPU_TIMES, SLOTS, WORKER, WORKER_RUNNING,
)
from .audit_intel_hot_thread_topology import (
    CHOOSE, CPU_SETS, DRAW, ENTROPY, HIGH, LOGICAL, VECTOR, TopologyProbe, cpu_set_record,
)
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_native_decode import STACK
from .compiler_application_preset import apply_application_preset
from .zlib_workload import MODULE, MODULE_SHA256


APPLICATION = r'C:\Games\ResearchHost.ExE'
SEED = 5489
CPU_ROWS = tuple(CpuSet(i, i // 2 if i < 16 else i - 8, int(i < 16), 0) for i in range(32))
SYSTEM_MASK = (1 << len(CPU_ROWS)) - 1
STEADY_TIMES = ((41, 18), (52, 12), (51, 33), (17, 60), (61, 16), (71, 0), (72, None), (73, 80), (83, 9))
SAMPLES = (
    CYCLES[0],
    (400, ((41, 12), (52, 8), (51, 30), (17, 6), (61, 13), (71, 0), (72, None), (73, 44), (83, 7))),
    (600, ((41, 14), (52, 10), (51, 32), (17, 45), (61, 15), (71, 0), (72, None), (73, 61), (83, 8))),
    (700, STEADY_TIMES),
    (1500, STEADY_TIMES),
    (2100, STEADY_TIMES),
    (2400, ((17, 180), (41, 220), (51, 300), (61, 16), (73, 80))),
    (2500, ((17, 0), (41, None))),
    (2600, ()),
)
RANGES = {
    'discover_cpu_sets': (0x10B49F, 0x10B656),
    'enable_automatic_affinity': (0x10B979, 0x10B983),
    'choose_only_when_hot_count_changes': (0x114DB0, 0x114DE0),
    'restore_released_threads': (0x115340, 0x1153F0),
    'promote_current_set': (ASSIGNMENT_DONE, 0x11550C),
}


class AutomaticControllerProbe(TopologyProbe, ControllerProbe):
    """Reuse the topology responses and worker API recorders in one initialized VM."""

    def __init__(self, image, source, raw, process_mask, cpu_rows=CPU_ROWS):
        super().__init__(image, source, raw)
        self.process_mask, self.cpu_rows = process_mask, cpu_rows
        self.queries = []
        self.responses = {CPU_SETS: (b''.join(map(cpu_set_record, cpu_rows)), True), LOGICAL: (b'', True)}
        self.seeds, self.draws, self.choices = [], [], []
        self.watch((CHOOSE, ENTROPY, DRAW), self.observe_placement)

    def windows_service(self, vm, pc, size, name):
        if name != 'GetProcessAffinityMask':
            return super().windows_service(vm, pc, size, name)
        assert vm.reg_read(x.UC_X86_REG_RCX) == PROCESS_HANDLE
        self.put(vm.reg_read(x.UC_X86_REG_RDX), 'Q', self.process_mask)
        self.put(vm.reg_read(x.UC_X86_REG_R8), 'Q', SYSTEM_MASK)
        vm.reg_write(x.UC_X86_REG_RAX, 1)

    def observe_placement(self, vm, pc, size, site):
        if site == CHOOSE:
            self.choices.append(vm.reg_read(x.UC_X86_REG_ECX))
        elif site == DRAW:
            self.draws.append(vm.reg_read(x.UC_X86_REG_EDX))
        else:
            self.seeds.append(SEED)
            self.put(vm.reg_read(x.UC_X86_REG_RCX), 'I', SEED)
            sp = vm.reg_read(x.UC_X86_REG_RSP)
            caller, = self.get(sp, 'Q')
            vm.reg_write(x.UC_X86_REG_RAX, 0)
            vm.reg_write(x.UC_X86_REG_RSP, sp + 8)
            vm.reg_write(x.UC_X86_REG_RIP, caller)

    def configure(self, image):
        self.settings()
        preset = apply_application_preset(self, image, APPLICATION)
        expected = process_preset(APPLICATION, *policy_inputs())
        assert preset['settings_after'] == expected['settings']
        for key in ('normalized_key', 'recognized', 'callback_rva'):
            assert preset[key] == expected[key]
        assert not preset['recognized'] and not preset['callback_rva']

        options, = self.get(self.base + OPTIONS, 'Q')
        slots = SLOTS | dict(PinnedThreadAffinity=(AFFINITY_OPTION, 'I'), PinnedThreadIdentityMap=(IDENTITY_OPTION, 'B'),
                             PinnedThreadDualCore=(DUAL_OPTION, 'B'), PinnedThreadExclusiveCores=(EXCLUSIVE_OPTION, 'B'))
        values = {name: self.get(self.get(options + slot, 'Q')[0] + 0x30, lane)[0]
                  for name, (slot, lane) in slots.items()}
        assert values['PinHotThreads'] == 1 and values['HotThreadThreshold'] == DEFAULT_HOT_THREAD_THRESHOLD
        assert not any(values[name] for name in slots.keys() - SLOTS.keys())
        pins = configured_pins(values['PinnedThreadAffinity'], bool(values['PinnedThreadDualCore']))
        assert pins.automatic and pins.enabled

        self.vm.reg_write(x.UC_X86_REG_RSP, STACK + 0xD008)
        self.vm.reg_write(x.UC_X86_REG_RBP, STACK + 0xD080)
        self.stop_at(PIN_GATE, PROCESS_AFFINITY_READY)
        assert self.get(self.base + SEATS, 'Idd') == (pins.seat_limit, CPU_IDLE_SHARE,
                                                    values['HotThreadThreshold'] * 0.01)
        assert self.get(self.base + PROCESS, 'Q') == (self.process_mask,)
        assert self.get(self.base + PINNED, 'Q') == (pins.mask,)
        assert self.get(self.base + AUTOMATIC, 'B') == (pins.automatic,)
        assert self.queries == [(CPU_SETS, 'size'), (CPU_SETS, 'data')]
        begin, end, limit = self.get(self.base + VECTOR, '3Q')
        assert begin <= end <= limit and end - begin == 12 * len(self.cpu_rows)
        topology = ProcessorTopology(tuple(CpuSet(*self.get(row, 'IIBxH')) for row in range(begin, end, 12)),
                                     *self.get(self.base + HIGH, '2Q'))
        assert topology == processor_topology(self.cpu_rows, ())

        self.put(self.base + WORKER_RUNNING, 'B', 1)
        self.run(WORKER, READ_CPU_TIMES)
        self.frame = self.vm.reg_read(x.UC_X86_REG_RBP)
        return dict(process_path=APPLICATION, recognized=False, callback_rva=preset['callback_rva'], settings=values,
                    automatic=pins.automatic, initial_pinned_mask=pins.mask, seat_limit=pins.seat_limit,
                    process_mask=self.process_mask, nonzero_class_mask=topology.nonzero_class_mask,
                    zero_class_mask=topology.zero_class_mask, topology_queries=self.queries)

    def cycle(self, process_time, system_time, samples, policy, previous, mask, words, activity):
        self.process_time, self.system_time = process_time, system_time
        self.timing = dict(samples)
        self.threads, self.affinity_handles = {}, {}
        self.opened, self.requests = [], []
        assert tuple(tid for tid, in self.tree_rows(self.frame + 0x68, 0x1C, 'I')) == previous
        assert self.get(self.base + PINNED, 'Q') == (mask,)
        self.stop_at(READ_CPU_TIMES, HOT_SET_READY)
        assert tuple(self.threads.values()) == samples
        native_selected = tuple(tid for tid, in self.tree_rows(self.frame + 0xB0, 0x1C, 'I'))
        start, end = self.get(self.frame + 0xE0, '2Q')
        native_ranked = tuple(self.get(address, 'I4xd') for address in range(start, end, 16))
        selected = hot_thread_candidates(samples, process_time, threshold_percent=policy['settings']['HotThreadThreshold'],
                                         seat_limit=policy['seat_limit'])
        ranked = ranked_thread_shares(samples, process_time)
        assert native_ranked == ranked and native_selected == selected
        assert self.get(self.frame + 0xA0, '2Q') == (activity.baseline.system, activity.baseline.process)
        assert self.get(self.frame + 0x84, 'I') == (activity.checked,) and activity.action == 'sample'

        before_calls, before_draws = len(self.choices), len(self.draws)
        self.stop_at(HOT_SET_READY, ASSIGNMENT_DONE)
        update = automatic_thread_placement(previous, mask, selected, (tid for tid, _ in ranked),
                                            self.process_mask, policy['nonzero_class_mask'], words)
        expected_chooser = [update.chooser_seats] if update.chooser_seats is not None else []
        assert self.choices[before_calls:] == expected_chooser
        assert self.get(self.base + PINNED, 'Q') == (update.mask,)
        assert not self.identity_masks()
        assert self.tree_rows(self.base + THREADS, 0x1C, '2IBB') == tuple((tid, tid, 1, 1) for tid in selected)
        assert self.opened == list(update.opened) and not self.affinity_handles, (previous, selected, self.opened, update)
        assert self.requests == list(update.requests), (previous, selected, self.requests, update)
        self.stop_at(ASSIGNMENT_DONE, READ_CPU_TIMES)
        assert not self.locked
        assert tuple(tid for tid, in self.tree_rows(self.frame + 0x68, 0x1C, 'I')) == selected
        return dict(process=process_time, system=system_time, thread_times=samples, ranked=native_ranked,
                    selected=native_selected, previous=previous, chooser_seat_arguments=expected_chooser,
                    draws=len(self.draws) - before_draws, prior_mask=mask, aggregate_mask=update.mask,
                    opened=self.opened, affinity_requests=self.requests, restored=update.restored)


def compare_cycles(image, raw, process_mask, cpu_rows=CPU_ROWS):
    probe = AutomaticControllerProbe(image, pefile.PE(data=raw, fast_load=True), raw, process_mask, cpu_rows)
    policy = probe.configure(image)

    expected_words = []

    def recorded_words():
        for word in placement_words(SEED):
            expected_words.append(word)
            yield word

    cycles, words = [], recorded_words()
    previous, mask = (), policy['initial_pinned_mask']
    baseline, checked, cold = CpuTotals(0, 0), 0, 0
    for index, (process_total, rows) in enumerate(SAMPLES, 1):
        process, system = times(process_total), times(index * 1000)
        samples = tuple((tid, times(total)) for tid, total in rows)
        activity = sampling_decision(CpuTotals(process.total, system.total), baseline, checked, cold)
        cycle = probe.cycle(process, system, samples, policy, previous, mask, words, activity)
        assert probe.draws == expected_words
        cycles.append(cycle)
        previous, mask = cycle['selected'], cycle['aggregate_mask']
        baseline, checked, cold = activity.baseline, activity.checked, activity.consecutive_cold

    assert [cycle['selected'] for cycle in cycles] == [(41, 51, 61, 73), (51, 73), (17, 73), (17, 73),
                                                        (), (), (17, 41, 51), (), ()]
    assert probe.choices == [4, 2, 3]
    if policy['nonzero_class_mask']:
        assert probe.seeds == [SEED]
        assert cycles[0]['aggregate_mask'] != cycles[1]['aggregate_mask'] == cycles[2]['aggregate_mask']
        assert [cycle['draws'] for cycle in cycles] == [13, 13, 0, 0, 0, 0, 13, 0, 0]
    else:
        assert not probe.seeds and not probe.draws and not any(c['aggregate_mask'] for c in cycles)
    return dict(startup=policy, seed_requests=probe.seeds, first_words=probe.draws[:4],
                words_sha256=sha256(struct.pack(f'<{len(probe.draws)}I', *probe.draws)).hexdigest(), cycles=cycles)


def audit(dll, library):
    raw = library.read_bytes()
    assert sha256(dll.read_bytes()).hexdigest() == REFERENCE_SHA256 and sha256(raw).hexdigest() == MODULE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert rip_target(code[0x10B97A], 0) == rip_target(code[0x114DB1], 0) == AUTOMATIC
    assert code[0x114DCA].operands[0].imm == CHOOSE and rip_target(code[0x114DD0], 0) == PINNED
    assert rip_target(code[0x1153A0], 1) == rip_target(code[0x1153BC], 1) == PROCESS
    assert rip_target(code[0x1153CB], 0) == LEGACY_API
    full = compare_cycles(image, raw, SYSTEM_MASK)
    limited = compare_cycles(image, raw, 0x3e)
    zero = compare_cycles(image, raw, 0)
    homogeneous = compare_cycles(image, raw, SYSTEM_MASK, tuple(row._replace(efficiency_class=0) for row in CPU_ROWS))
    assert full['words_sha256'] == limited['words_sha256'] == zero['words_sha256']
    assert [c['aggregate_mask'] for c in full['cycles']] == [c['aggregate_mask'] for c in limited['cycles']]
    assert [c['opened'] for c in zero['cycles']] == [c['opened'] for c in full['cycles']]
    assert not any(c['affinity_requests'] for c in zero['cycles'])
    assert all(c['affinity_requests'] == [(tid, SYSTEM_MASK) for tid in c['restored']] for c in homogeneous['cycles'])
    return dict(sha256=REFERENCE_SHA256, source_module_sha256=MODULE_SHA256, ranges=ranges,
                fixture=dict(cpu_sets=CPU_ROWS, entropy_seed=SEED, topology='One synthetic processor group',
                             services='Windows snapshot, clock, affinity and topology responses emulated in Unicorn'),
                matches_portable=['processor topology', 'thread scores', 'hot-set membership', 'MT19937 words',
                                  'aggregate mask', 'active and restored affinity requests'],
                full_process_mask=full, restricted_process_mask=limited, zero_process_mask=zero,
                all_efficiency_classes_zero=homogeneous)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / MODULE_SHA256[:16] / MODULE
    args.out.write_text(json.dumps(audit(args.dll, library), indent=2) + '\n')
