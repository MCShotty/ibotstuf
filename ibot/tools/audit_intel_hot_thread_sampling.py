"""Replay Intel's hot-thread startup, CPU-time scoring and admission in an offline compiler VM."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as x

from ibot.reference.application_presets import process_preset
from ibot.reference.hot_thread_sampling import (
    CPU_IDLE_SHARE, DEFAULT_COLD_TIME_LIMIT, DEFAULT_DETECT_INTERVAL_SECONDS, DEFAULT_HOT_THREAD_THRESHOLD,
    DEFAULT_THREAD_LIMIT, GRAPHICS_MODULES, CpuTimes, CpuTotals, SamplingDecision, hot_thread_candidates,
    next_sample_deadline, ranked_thread_shares, sampling_decision,
)
from .audit_intel_compiler_application_presets import policy_inputs
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL
from .audit_intel_x86_native_decode import RETURN, STACK
from .audit_package_btf0 import TRACE_AGENT_SHA256
from .audit_package_mono_optimization_passes import BASES, ModuleCompiler
from .compiler_application_preset import apply_application_preset
from .zlib_workload import MODULE, MODULE_SHA256


PIN_GATE, PIN_DISABLED, POLICY_READY = 0x10B47D, 0x10BB5F, 0x10B846
WORKER, READ_CPU_TIMES, CPU_TIMES_READY = 0x113480, 0x1135DC, 0x113623
UNLOCK_BEFORE_TIMES = 0x1135D0
SAMPLE, WAIT, STOP = 0x113980, 0x113913, 0x115B26
SCORE_THREADS, HOT_SET_READY = 0x1139BA, 0x114058
DEADLINE, DEADLINE_READY = 0x1158BB, 0x1158EA
COLD_LIMIT, SEATS, THRESHOLD = 0x2251F90, 0x2251F94, 0x2251FA0
WORKER_RUNNING = 0x2251FC0
PROCESS_HANDLE = (1 << 64) - 1
SLOTS = {'PinHotThreads': (0x318, 'B'), 'DetectProcessColdTimes': (0x320, 'I'),
         'HotThreadThreshold': (0x328, 'I'), 'HotThreadDetectInterval': (0x330, 'I')}
SERVICES = ('GetSystemCpuSetInformation', 'GetLogicalProcessorInformationEx', 'GetCurrentProcess',
            'GetProcessTimes', 'GetSystemTimes', 'GetModuleHandleA', 'GetThreadId', 'GetThreadTimes', 'CloseHandle')
RANGES = {
    'pin_gate': (PIN_GATE, 0x10B49F),
    'publish_default_limits_and_threshold': (0x10B807, POLICY_READY),
    'register_worker': (0x10BA97, 0x10BAE9),
    'startup_warmup': (WORKER, READ_CPU_TIMES),
    'cpu_time_and_idle_check': (READ_CPU_TIMES, 0x1136C6),
    'cold_module_checks': (0x1136C6, WAIT),
    'read_detection_interval': (WAIT, 0x11394F),
    'rank_thread_scores': (0x112C40, 0x113329),
    'thread_scores_and_hot_set': (SCORE_THREADS, HOT_SET_READY),
    'compute_next_deadline': (DEADLINE, DEADLINE_READY),
}


def inspect(dll, image):
    code, ranges = observe_instruction_ranges(dll, image, RANGES)
    assert rip_target(code[PIN_GATE], 1) == OPTIONS_GLOBAL
    assert rip_target(code[0x10BAAC], 1) == WORKER
    assert rip_target(code[0x10B83E], 0) == rip_target(code[0x113D47], 1) == THRESHOLD
    assert code[0x113D4F].mnemonic == 'jb'
    assert struct.unpack('<d', image.get_data(rip_target(code[0x10B836], 1), 8)) == (0.01,)
    for name, load in (('PinHotThreads', 0x10B484), ('DetectProcessColdTimes', 0x11351E),
                       ('HotThreadThreshold', 0x10B82A), ('HotThreadDetectInterval', 0x11391A)):
        assert code[load].operands[1].mem.disp == SLOTS[name][0]
    return ranges


class SamplingProbe(ModuleCompiler):
    def __init__(self, image, source, raw):
        super().__init__(image, source, raw, BASES[1], filename=MODULE)
        self.services = []
        self.module_queries = []
        imports = {i.name.decode(): i.address for lib in image.DIRECTORY_ENTRY_IMPORT for i in lib.imports if i.name}
        for index, name in enumerate(SERVICES):
            stub = RETURN + 0x890 + 8 * index
            self.put(imports[name], 'Q', stub)
            self.vm.mem_write(stub, b'\xc3')
            self.vm.hook_add(UC_HOOK_CODE, self.windows_service, name, begin=stub, end=stub)

    def windows_service(self, vm, pc, size, name):
        self.services.append(name)
        first, second, third, fourth, rsp = (vm.reg_read(register) for register in (
            x.UC_X86_REG_RCX, x.UC_X86_REG_RDX, x.UC_X86_REG_R8, x.UC_X86_REG_R9, x.UC_X86_REG_RSP,
        ))
        result = 1
        if name == 'GetCurrentProcess':
            result = PROCESS_HANDLE
        elif name in ('GetSystemCpuSetInformation', 'GetLogicalProcessorInformationEx'):
            assert first == (0 if name == 'GetSystemCpuSetInformation' else 0xffff) and not second
            self.put(third, 'I', 0)
            result = 0
        elif name == 'GetSystemTimes':
            self.put(first, 'Q', 0)
            self.put(second, 'Q', self.system_time.kernel)
            self.put(third, 'Q', self.system_time.user)
        elif name in ('GetProcessTimes', 'GetThreadTimes'):
            times = self.process_time if first == PROCESS_HANDLE else self.threads[first][1]
            assert (first == PROCESS_HANDLE) == (name == 'GetProcessTimes')
            result = int(times is not None)
            if times is not None:
                user, = self.get(rsp + 0x28, 'Q')
                for address, value in zip((second, third, fourth, user), (0, 0, *times), strict=True):
                    self.put(address, 'Q', value)
        elif name == 'GetModuleHandleA':
            module = bytes(vm.mem_read(first, 32)).split(b'\0', 1)[0].decode('ascii')
            assert module in GRAPHICS_MODULES
            self.module_queries.append(module)
            result = 0x330000 if module in self.graphics else 0
        elif name == 'GetThreadId':
            result = self.threads[first][0]
        else:
            assert name == 'CloseHandle' and first in self.threads
        vm.reg_write(x.UC_X86_REG_RAX, result)

    def stop_at(self, start, *targets):
        def stop(vm, pc, size, rva):
            vm.emu_stop()

        hooks = self.watch(targets, stop)
        try:
            self.vm.ctl_flush_tb()
            self.vm.emu_start(self.base + start, 0, count=2_000_000)
            target = self.vm.reg_read(x.UC_X86_REG_RIP) - self.base
            assert target in targets, (hex(start), hex(target))
            return target
        finally:
            for hook in hooks:
                self.vm.hook_del(hook)

    def activate(self, image, process_path, catalog):
        self.settings()
        preset = apply_application_preset(self, image, process_path)
        expected = process_preset(process_path, *catalog)
        assert all(preset[k] == expected[k] for k in ('normalized_key', 'recognized', 'callback_rva'))
        assert preset['settings_after'] == expected['settings']
        options, = self.get(self.base + OPTIONS_GLOBAL, 'Q')
        values = {name: self.get(self.get(options + slot, 'Q')[0] + 0x30, lane)[0]
                  for name, (slot, lane) in SLOTS.items()}
        assert values['DetectProcessColdTimes'] == DEFAULT_COLD_TIME_LIMIT
        assert values['HotThreadDetectInterval'] == DEFAULT_DETECT_INTERVAL_SECONDS
        self.vm.reg_write(x.UC_X86_REG_RSP, STACK + 0xD008)
        self.vm.reg_write(x.UC_X86_REG_RBP, STACK + 0xD080)
        self.services.clear()
        previous = self.get(self.base + SEATS, 'Idd')
        exit_rva = self.stop_at(PIN_GATE, PIN_DISABLED, POLICY_READY)
        ready = exit_rva == POLICY_READY
        configured = self.get(self.base + SEATS, 'Idd')
        assert ready == bool(values['PinHotThreads'])
        if ready:
            assert configured == (DEFAULT_THREAD_LIMIT, CPU_IDLE_SHARE, values['HotThreadThreshold'] * 0.01)
            assert self.services == ['GetCurrentProcess', *SERVICES[:2]]
            self.put(self.base + WORKER_RUNNING, 'B', 1)
            self.run(WORKER, READ_CPU_TIMES)
            self.frame = self.vm.reg_read(x.UC_X86_REG_RBP)
            assert self.get(self.base + COLD_LIMIT, 'I') == (values['DetectProcessColdTimes'],)
            assert self.get(self.frame + 0xdc, 'I') == (2 * values['DetectProcessColdTimes'],)
        else:
            assert not self.services and configured == previous
            assert not hot_thread_candidates(((1, CpuTimes(1, 1)),), CpuTimes(1, 1), pin_hot_threads=ready)
        policy = dict(zip(('seat_limit', 'idle_share', 'minimum_thread_share'), configured, strict=True))
        return dict(process_path=process_path, callback_rva=preset['callback_rva'], settings=values, reached=exit_rva,
                    enabled=ready, native_policy=policy if ready else None)

    def check_sampling(self, process, system, baseline, checked, cold, graphics=()):
        self.process_time, self.system_time, self.graphics = process, system, graphics
        frame = self.frame
        self.put(frame + 0x78, 'I', cold)
        self.put(frame + 0x84, 'I', checked)
        self.put(frame + 0xa0, '2Q', baseline.system, baseline.process)
        self.module_queries.clear()
        reached = self.stop_at(READ_CPU_TIMES, SAMPLE, WAIT, STOP)
        if reached == WAIT:
            self.run(UNLOCK_BEFORE_TIMES, READ_CPU_TIMES)
        assert not self.locked
        system_total, process_total = self.get(frame + 0xa0, '2Q')
        decision = SamplingDecision({SAMPLE: 'sample', WAIT: 'wait', STOP: 'stop'}[reached],
                                    self.get(frame + 0x84, 'I')[0], self.get(frame + 0x78, 'I')[0],
                                    CpuTotals(process_total, system_total))
        assert decision == sampling_decision(CpuTotals(process.total, system.total), baseline, checked, cold,
                                             loaded_modules=graphics)
        return dict(previous=baseline._asdict(), current=dict(process=process.total, system=system.total),
                    checked=checked, consecutive_cold=cold, loaded=graphics, queries=self.module_queries.copy(),
                    reached=reached, result={**decision._asdict(), 'baseline': decision.baseline._asdict()})

    def check_threads(self, process, samples, threshold, seat_limit):
        self.process_time, self.system_time = process, CpuTimes(0, 0)
        self.threads = dict(enumerate(samples, 1000))
        frame = self.frame
        handles = self.reserve(max(8, 8 * len(samples)))
        scores = self.reserve(16 * (len(samples) + 1))
        self.put(handles, f'{len(samples)}Q', *self.threads)
        self.put(self.base + SEATS, 'I', seat_limit)
        self.run(READ_CPU_TIMES, CPU_TIMES_READY)
        self.put(frame + 0x30, '3Q', handles, handles + 8 * len(samples), handles + 8 * len(samples))
        self.put(frame + 0xe0, '3Q', scores, scores, scores + 16 * (len(samples) + 1))
        self.vm.reg_write(x.UC_X86_REG_RBX, scores)
        self.run(SCORE_THREADS, HOT_SET_READY)

        start, end = self.get(frame + 0xe0, '2Q')
        ranked = tuple(self.get(address, 'I4xd') for address in range(start, end, 16))
        head, length = self.get(frame + 0xb0, '2Q')

        def keys(node):
            if node == head:
                return ()
            left, _, right, thread = self.get(node, '3Q4xI')
            return (*keys(left), thread, *keys(right))

        selected = keys(self.get(head + 8, 'Q')[0])
        assert len(selected) == length
        assert ranked == ranked_thread_shares(samples, process)
        assert selected == hot_thread_candidates(samples, process, threshold_percent=threshold, seat_limit=seat_limit)
        return dict(input_threads=len(samples), ranked_threads=len(ranked), seat_limit=seat_limit, selected=selected,
                    rank_sha256=sha256(b''.join(struct.pack('<Id', *row) for row in ranked)).hexdigest(),
                    first_scores=ranked[:max(1, seat_limit + 1)])

    def check_deadline(self, now, interval):
        self.vm.reg_write(x.UC_X86_REG_RDI, now)
        self.vm.reg_write(x.UC_X86_REG_ESI, interval & 0xffffffff)
        self.run(DEADLINE, DEADLINE_READY)
        deadline = self.vm.reg_read(x.UC_X86_REG_RDI)
        assert deadline == next_sample_deadline(now, interval)
        return dict(now_ns=now, interval_seconds=interval, deadline_ns=deadline)


def thread_cases(probe, threshold):
    def times(total):
        return CpuTimes(total // 3, total - total // 3) if total is not None else None

    boundary = ((41, 11), (52, 7), (51, 13), (17, 5), (61, 12), (71, 0), (72, None), (73, 16), (83, 6))
    cases = dict(thresholds=(100, boundary, 8), four_seats=(100, boundary, 4),
                 duplicate_id=(100, ((7, 25), (8, 10), (7, 24), (9, 15), (10, 14)), 4),
                 tied_small=(100, ((8, 20), (5, 10), (3, 19), (2, 16), (4, 16), (6, 16)), 4),
                 totals_zero=(0, boundary, 4), no_threads=(100, (), 4), no_seats=(100, boundary, 0),
                 wide_times=(0x82100000000007ff, ((5, 0x4710000000000123), (7, 0x101000000000000d)), 4))
    for count in (32, 33, 42, 64):
        samples = tuple((i + 1, 16 if (i * 5 + 1) % 9 < 3 else 5 + ((i * 7) % 4)) for i in range(count))
        cases[f'tied_{count}'] = (100, samples, 4)
    return {name: probe.check_threads(times(process), tuple((tid, times(total)) for tid, total in rows), threshold, limit)
            for name, (process, rows, limit) in cases.items()}


def audit(dll, library, agent):
    raw = library.read_bytes()
    assert sha256(dll.read_bytes()).hexdigest() == REFERENCE_SHA256 and sha256(raw).hexdigest() == MODULE_SHA256
    assert sha256(agent.read_bytes()).hexdigest() == TRACE_AGENT_SHA256
    trace_agent = pefile.PE(str(agent), fast_load=True)
    trace_agent.parse_data_directories(directories=[1])
    placement_apis = ('GetThreadTimes', 'SetThreadAffinityMask', 'SetThreadGroupAffinity', 'GetSystemCpuSetInformation')
    assert all(i.name.decode() not in placement_apis for dll in trace_agent.DIRECTORY_ENTRY_IMPORT
               for i in dll.imports if i.name)
    image = pefile.PE(str(dll), fast_load=True)
    image.parse_data_directories(directories=[1])
    ranges = inspect(dll, image)
    probe = SamplingProbe(image, pefile.PE(data=raw, fast_load=True), raw)
    catalog = policy_inputs()
    initial = []
    admission = {}
    for name, enabled, threshold in (('ResearchHost', True, DEFAULT_HOT_THREAD_THRESHOLD),
                                     ('Cyberpunk2077', False, 6), ('FarCry6', True, 12)):
        result = probe.activate(image, rf'C:\Games\{name}.ExE', catalog)
        assert result['enabled'] == enabled and result['settings']['HotThreadThreshold'] == threshold
        initial.append(result)
        if enabled:
            admission[name] = thread_cases(probe, threshold)
    assert admission['ResearchHost']['thresholds']['selected'] == (41, 51, 52, 61, 73, 83)
    assert admission['FarCry6']['thresholds']['selected'] == (51, 61, 73)

    activity = dict(baseline=(CpuTotals(0, 0), 0, 0, 100, 1000, ()),
                    above_one_percent=(CpuTotals(90, 1000), 1, 1, 101, 2000, ()),
                    equal_one_percent=(CpuTotals(90, 1000), 1, 0, 100, 2000, ()),
                    zero_system_delta=(CpuTotals(90, 2000), 1, 0, 100, 2000, ()),
                    graphics_loaded=(CpuTotals(90, 1000), 1, 2, 100, 2000, ('D3D12Core.dll',)),
                    fifth_cold_check=(CpuTotals(90, 1000), 4, 4, 100, 2000, ()),
                    tenth_check_completed=(CpuTotals(90, 1000), 10, 0, 100, 2000, ()))
    checks = {name: probe.check_sampling(CpuTimes(1, process - 1), CpuTimes(500, system - 500),
                                        baseline, checked, cold, graphics)
              for name, (baseline, checked, cold, process, system, graphics) in activity.items()}
    assert checks['equal_one_percent']['queries'] == list(GRAPHICS_MODULES)
    assert checks['graphics_loaded']['queries'] == list(GRAPHICS_MODULES[:2])
    latest = (1 << 63) - 1
    deadlines = [probe.check_deadline(now, interval) for now, interval in (
        (12_500_000_000, 5), (1, 0), (1, -1), (latest - 5_000_000_001, 5), (latest - 5_000_000_000, 5),
        (latest - 5_000_000_000, 6),
    )]
    return dict(sha256=REFERENCE_SHA256, source_module_sha256=MODULE_SHA256, ranges=ranges,
                trace_agent=dict(sha256=TRACE_AGENT_SHA256, direct_imports_of_checked_apis=[]),
                fixture=dict(topology='empty CPU-set and logical-processor results', services=SERVICES,
                             input='synthetic process, system and thread FILETIMEs and module presence',
                             boundary='Candidate thread set before core assignment'),
                startup=initial, cpu_activity_checks=checks, sample_deadlines=deadlines, hot_thread_admission=admission)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--module', type=Path)
    cli.add_argument('--agent', type=Path)
    cli.add_argument('--out', required=True, type=Path)
    args = cli.parse_args()
    inputs = args.dll.resolve().parent.parent
    library = args.module or inputs / MODULE_SHA256[:16] / MODULE
    agent = args.agent or inputs / TRACE_AGENT_SHA256[:16] / 'trace-agent.exe'
    args.out.write_text(json.dumps(audit(args.dll, library, agent), indent=2) + '\n')
