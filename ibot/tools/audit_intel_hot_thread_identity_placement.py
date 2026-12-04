"""Replay the stock FFXIV and Homeworld 3 automatic identity-map policies."""

import argparse
from collections import Counter
import gc
from hashlib import sha256
import json
from pathlib import Path
import struct

import pefile
from unicorn import x86_const as x

from ibot.reference.application_presets import process_preset
from ibot.reference.hot_thread_affinity import configured_pins
from ibot.reference.hot_thread_identity_placement import (
    IDENTITY_ATTEMPTS, IdentityPlacementState, automatic_identity_placement,
)
from ibot.reference.hot_thread_sampling import (
    CPU_IDLE_SHARE, DEFAULT_HOT_THREAD_THRESHOLD, CpuTotals, hot_thread_candidates, ranked_thread_shares,
    sampling_decision,
)
from ibot.reference.hot_thread_topology import CpuSet, ProcessorTopology, placement_words, processor_topology
from .audit_intel_compiler_application_presets import policy_inputs
from .audit_intel_hot_thread_affinity import (
    AFFINITY_OPTION, ASSIGN, AUTOMATIC, DUAL_OPTION, EXCLUSIVE_OPTION, IDENTITIES, IDENTITY_OPTION, LEGACY_API, OPTIONS,
    PINNED, PROCESS, SEATS, THREADS,
)
from .audit_intel_hot_thread_automatic_controller import (
    CPU_ROWS, SAMPLES as AUTOMATIC_SAMPLES, SEED, SYSTEM_MASK, AutomaticControllerProbe,
)
from .audit_intel_hot_thread_controller import ASSIGNMENT_DONE, PROCESS_AFFINITY_READY, times
from .audit_intel_hot_thread_sampling import HOT_SET_READY, PIN_GATE, READ_CPU_TIMES, SLOTS, WORKER, WORKER_RUNNING
from .audit_intel_hot_thread_topology import CHOOSE, CPU_SETS, HIGH, VECTOR, cpu_set_record
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_x86_native_decode import STACK
from .compiler_application_preset import apply_application_preset
from .zlib_workload import MODULE, MODULE_SHA256


FALLBACK = 0x114B60
STOCK = {'ffxiv_dx11': (0x8CAA0, False), 'Homeworld3': (0x8CD60, True)}
NARROW_CPU_ROWS = tuple(row._replace(efficiency_class=int(row.logical_processor in (2, 3))) for row in CPU_ROWS)
SAMPLES = tuple((times(process), times(index * 1000), tuple((tid, times(total)) for tid, total in rows))
                for index, (process, rows) in enumerate((AUTOMATIC_SAMPLES[i] for i in (0, 1, 2, 4, 6)), 1))
RANGES = {
    'select_identity_mode': (HOT_SET_READY, 0x1140C8),
    'remove_departing_mask': (0x114135, 0x11414E),
    'reuse_or_choose_identity_mask': (ASSIGN, 0x1149C0),
    'fallback_after_64_attempts': (FALLBACK, 0x114BF1),
    'clear_and_restore_empty_hot_set': (0x114CD0, 0x114DB0),
    'request_exclusive_complement': (0x114E26, 0x114F01),
    'restore_departures_without_exclusivity': (0x115340, 0x1153F0),
}


class IdentityControllerProbe(AutomaticControllerProbe):
    def __init__(self, image, source, raw, application, process_mask, cpu_rows):
        super().__init__(image, source, raw, process_mask)
        self.application, self.cpu_rows = application, cpu_rows
        self.responses[CPU_SETS] = b''.join(map(cpu_set_record, cpu_rows)), True
        self.attempted, self.fallbacks = [], []
        self.watch((FALLBACK,), self.observe_fallback)

    def current_identity(self, vm):
        return self.get(vm.reg_read(x.UC_X86_REG_R14) + 0x1C, 'I')[0]

    def observe_placement(self, vm, pc, size, site):
        super().observe_placement(vm, pc, size, site)
        if site == CHOOSE:
            assert self.choices[-1] == 1
            self.attempted.append(self.current_identity(vm))

    def observe_fallback(self, vm, pc, size, site):
        self.fallbacks.append(self.current_identity(vm))

    def configure(self, image):
        self.settings()
        path = rf'C:\Games\{self.application}.ExE'
        preset = apply_application_preset(self, image, path)
        expected = process_preset(path, *policy_inputs())
        callback, exclusive = STOCK[self.application]
        assert preset['recognized'] and preset['callback_rva'] == callback
        assert all(preset[key] == expected[key] for key in ('normalized_key', 'recognized', 'callback_rva'))
        assert preset['settings_after'] == expected['settings']

        options, = self.get(self.base + OPTIONS, 'Q')
        slots = SLOTS | dict(PinnedThreadAffinity=(AFFINITY_OPTION, 'I'), PinnedThreadIdentityMap=(IDENTITY_OPTION, 'B'),
                             PinnedThreadDualCore=(DUAL_OPTION, 'B'), PinnedThreadExclusiveCores=(EXCLUSIVE_OPTION, 'B'))
        values = {name: self.get(self.get(options + slot, 'Q')[0] + 0x30, lane)[0]
                  for name, (slot, lane) in slots.items()}
        assert values['PinHotThreads'] == 1 and values['HotThreadThreshold'] == DEFAULT_HOT_THREAD_THRESHOLD
        assert values['PinnedThreadIdentityMap'] == 1 and values['PinnedThreadExclusiveCores'] == exclusive
        assert values['PinnedThreadAffinity'] == values['PinnedThreadDualCore'] == 0
        pins = configured_pins(values['PinnedThreadAffinity'], bool(values['PinnedThreadDualCore']))
        assert pins.automatic and pins.enabled

        self.vm.reg_write(x.UC_X86_REG_RSP, STACK + 0xD008)
        self.vm.reg_write(x.UC_X86_REG_RBP, STACK + 0xD080)
        self.stop_at(PIN_GATE, PROCESS_AFFINITY_READY)
        assert self.get(self.base + SEATS, 'Idd') == (pins.seat_limit, CPU_IDLE_SHARE, values['HotThreadThreshold'] * 0.01)
        assert self.get(self.base + PROCESS, 'Q') == (self.process_mask,)
        assert self.get(self.base + AUTOMATIC, 'B') == (pins.automatic,)
        assert self.state() == IdentityPlacementState()
        assert self.queries == [(CPU_SETS, 'size'), (CPU_SETS, 'data')]
        begin, end, limit = self.get(self.base + VECTOR, '3Q')
        assert begin <= end <= limit and end - begin == 12 * len(self.cpu_rows)
        topology = ProcessorTopology(tuple(CpuSet(*self.get(row, 'IIBxH')) for row in range(begin, end, 12)),
                                      *self.get(self.base + HIGH, '2Q'))
        assert topology == processor_topology(self.cpu_rows, ())

        self.put(self.base + WORKER_RUNNING, 'B', 1)
        self.run(WORKER, READ_CPU_TIMES)
        self.frame = self.vm.reg_read(x.UC_X86_REG_RBP)
        return dict(process_path=path, callback_rva=callback, settings=values, automatic=pins.automatic,
                    seat_limit=pins.seat_limit, process_mask=self.process_mask, cpu_set_queries=self.queries,
                    nonzero_class_mask=topology.nonzero_class_mask, zero_class_mask=topology.zero_class_mask)

    def state(self):
        return IdentityPlacementState(self.get(self.base + PINNED, 'Q')[0],
                                       self.tree_rows(self.base + IDENTITIES, 0x20, 'I4xQ'))

    def cycle(self, process_time, system_time, samples, policy, previous, words, activity):
        self.process_time, self.system_time = process_time, system_time
        self.timing = dict(samples)
        self.threads, self.affinity_handles = {}, {}
        self.opened, self.requests = [], []
        assert self.state() == previous
        assert self.tree_rows(self.frame + 0x68, 0x1C, 'I') == tuple((tid,) for tid, _ in previous.bindings)
        self.stop_at(READ_CPU_TIMES, HOT_SET_READY)
        assert tuple(self.threads.values()) == samples
        selected = tuple(tid for tid, in self.tree_rows(self.frame + 0xB0, 0x1C, 'I'))
        assert selected == hot_thread_candidates(samples, process_time,
                                                  threshold_percent=policy['settings']['HotThreadThreshold'],
                                                  seat_limit=policy['seat_limit'])
        start, end = self.get(self.frame + 0xE0, '2Q')
        ranked = tuple(self.get(address, 'I4xd') for address in range(start, end, 16))
        assert ranked == ranked_thread_shares(samples, process_time)
        assert self.get(self.frame + 0xA0, '2Q') == (activity.baseline.system, activity.baseline.process)
        assert self.get(self.frame + 0x84, 'I') == (activity.checked,) and activity.action == 'sample'

        before_attempts, before_fallbacks, before_draws = len(self.attempted), len(self.fallbacks), len(self.draws)
        self.stop_at(HOT_SET_READY, ASSIGNMENT_DONE)
        update = automatic_identity_placement(previous, selected, (tid for tid, _ in ranked), self.process_mask,
                                              policy['nonzero_class_mask'], words,
                                              exclusive=bool(policy['settings']['PinnedThreadExclusiveCores']))
        attempts = tuple(Counter(self.attempted[before_attempts:]).items())
        fallbacks = tuple(self.fallbacks[before_fallbacks:])
        assert attempts == update.chooser_attempts and fallbacks == update.fallback_threads
        state = self.state()
        assert state == update.state
        assert self.tree_rows(self.base + THREADS, 0x1C, '2IBB') == tuple((tid, tid, 1, 1) for tid in selected)
        assert self.opened == list(update.opened) and not self.affinity_handles
        assert self.requests == list(update.requests), (self.requests, update.requests)

        self.stop_at(ASSIGNMENT_DONE, READ_CPU_TIMES)
        assert not self.locked and self.tree_rows(self.frame + 0x68, 0x1C, 'I') == tuple((tid,) for tid in selected)
        return dict(selected=selected, ranked=ranked, aggregate_mask=state.mask, bindings=state.bindings,
                    chooser_attempts=attempts, fallback_threads=fallbacks, draws=len(self.draws) - before_draws,
                    opened=self.opened, affinity_requests=self.requests), state


def compare_cycles(image, raw, application, process_mask, cpu_rows, sample_count):
    probe = IdentityControllerProbe(image, pefile.PE(data=raw, fast_load=True), raw, application, process_mask, cpu_rows)
    policy = probe.configure(image)
    expected_words = []

    def recorded_words():
        for word in placement_words(SEED):
            expected_words.append(word)
            yield word

    cycles, words = [], recorded_words()
    state = IdentityPlacementState()
    baseline, checked, cold = CpuTotals(0, 0), 0, 0
    for process, system, samples in SAMPLES[:sample_count]:
        activity = sampling_decision(CpuTotals(process.total, system.total), baseline, checked, cold)
        cycle, state = probe.cycle(process, system, samples, policy, state, words, activity)
        assert probe.draws == expected_words
        cycles.append(cycle)
        baseline, checked, cold = activity.baseline, activity.checked, activity.consecutive_cold

    assert [cycle['selected'] for cycle in cycles] == [(41, 51, 61, 73), (51, 73), (17, 73), (), (17, 41, 51)][:sample_count]
    assert probe.seeds == [SEED]
    return dict(policy=policy, rng=dict(seed_requests=probe.seeds, words=len(probe.draws),
                                       words_sha256=sha256(struct.pack(f'<{len(probe.draws)}I', *probe.draws)).hexdigest()),
                cycles=cycles)


def audit(dll, library):
    raw = library.read_bytes()
    assert sha256(dll.read_bytes()).hexdigest() == REFERENCE_SHA256 and sha256(raw).hexdigest() == MODULE_SHA256
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert code[0x11408F].operands[1].mem.disp == IDENTITY_OPTION
    assert rip_target(code[0x114136], 0) == rip_target(code[0x114964], 0) == AUTOMATIC
    assert rip_target(code[0x114147], 0) == rip_target(code[0x1149B1], 0) == PINNED
    assert code[0x11496D].operands[1].imm == IDENTITY_ATTEMPTS and code[0x11498E].operands[0].imm == CHOOSE
    assert rip_target(code[FALLBACK], 1) == PROCESS and rip_target(code[0x114B67], 1) == HIGH
    assert rip_target(code[0x114D3F], 0) == PINNED
    assert rip_target(code[0x114DA4], 0) == rip_target(code[0x114EDE], 0) == LEGACY_API

    cases = {}
    workloads = (
        ('ffxiv_dx11', 'ffxiv_dx11', SYSTEM_MASK, CPU_ROWS, 5),
        ('homeworld3', 'Homeworld3', SYSTEM_MASK, CPU_ROWS, 5),
        ('homeworld3_exhausted', 'Homeworld3', SYSTEM_MASK, NARROW_CPU_ROWS, 3),
        ('homeworld3_restricted', 'Homeworld3', 0x3, NARROW_CPU_ROWS, 2),
    )
    for name, application, mask, rows, count in workloads:
        cases[name] = compare_cycles(image, raw, application, mask, rows, count)
        gc.collect()
    stock = [cases[app]['cycles'] for app in ('ffxiv_dx11', 'homeworld3')]
    for cycles in stock:
        assert [cycle['aggregate_mask'] for cycle in cycles] == [0xC0C0, 0x8080, 0x8080, 0, 0x2028]
        assert cycles[0]['bindings'] == ((41, 0x40), (51, 0x8000), (61, 0x4000), (73, 0x80))
        assert cycles[2]['bindings'] == ((17, 0x8000), (73, 0x80))
        assert cycles[4]['bindings'] == ((17, 0x20), (41, 0x2000), (51, 0x8))
    exhausted = cases['homeworld3_exhausted']['cycles']
    assert exhausted[0]['chooser_attempts'] == ((41, 1), (51, 3), (61, 64), (73, 64))
    assert exhausted[0]['fallback_threads'] == (61, 73) and exhausted[1]['aggregate_mask'] == 4
    assert exhausted[1]['bindings'] == ((51, 4), (73, 8))
    restricted = cases['homeworld3_restricted']['cycles'][0]
    assert restricted['bindings'] == ((41, 8), (51, 4), (61, 2), (73, 2))
    assert [tid for tid, _ in restricted['affinity_requests']] == [61, 73, 52, 83, 17]
    return dict(sha256=REFERENCE_SHA256, source_module_sha256=MODULE_SHA256, ranges=ranges,
                fixture=dict(cpu_sets=CPU_ROWS, exhausted_cpu_sets=NARROW_CPU_ROWS, entropy_seed=SEED,
                             sampling_inputs=[dict(process=process, system=system, threads=threads)
                                              for process, system, threads in SAMPLES],
                             services='Synthetic successful opens and argument-recording affinity calls in Unicorn'),
                matches_portable=['CPU-set topology', 'ranked thread scores', 'selected IDs', 'MT19937 stream',
                                  'identity bindings and aggregate mask', 'thread opens and requested affinity masks'],
                cases=cases)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    library = args.module or args.dll.resolve().parent.parent / MODULE_SHA256[:16] / MODULE
    args.out.write_text(json.dumps(audit(args.dll, library), indent=2) + '\n')
