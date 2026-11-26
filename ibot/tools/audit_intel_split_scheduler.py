"""Replay Intel's split strategy construction and per-function scheduling."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import (
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RIP, UC_X86_REG_RSP,
)

from ibot.reference.function_splitting import SPLIT_RANDOM_MODULUS, partition_split_work, select_split_strategy
from .audit_intel_cold_function_split import REORDER, SPLIT, STRATEGY_TABLE
from .audit_intel_ext_tsp_inputs import NO_THREADS
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_layout_modes import SPLIT_ENABLED, SPLIT_STRATEGY
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_split_function_order import FunctionOrderProbe
from .audit_intel_split_profile_baseline import BASELINE
from .audit_intel_split_profile_call_graph import BUILD_CALL_INDEX
from .audit_intel_split_random_strategies import SEED
from .audit_intel_x86_shortening import RETURN, map_ranges


SCHEDULE, RUN_JOB_RANGE, SUBMIT, DISPATCH = 0x37B730, 0x320F50, 0x321100, 0x3208D0
OPTION_VALUES, OPTION_VALUES_READY = 0x213360, 0x2135D2
THREADS, BATCHES, THREAD_POOL, REORDER_OPTION = 0x22048A8, 0x22047C8, 0x22049E8, 0x2209EB0
RELEASE_ALIGNED, LOG_INIT, LOG_CLOSE, KERNEL_EXIT, WRITE_MESSAGE = 0x281290, 0x57D9E0, 0x57D9A0, 0x16FF5C4, 0x2C2BE0
ARENA = 0x5B00000
CONTEXT, PASS, RESULT, LOG, POOL, OPTION, SYNC_RANGE = (ARENA + i for i in (0, 0x800, 0x900, 0xA00, 0xB00, 0xC00, 0xD00))
CALLBACKS = (ALLOW, WAIT, CONFIGURE) = (ARENA + 0x1000, ARENA + 0x1010, ARENA + 0x1020)
STRATEGIES = {"profile2": STRATEGY_TABLE, "cdsplit": 0x1B6EAD0, "random2": 0x1B6EAF0, "randomN": 0x1B6EB10, "all": 0x1B6EB30}
TABLES = {table: 4 for table in STRATEGIES.values()} | {0x1B6EB50: 6, 0x1B6EB80: 6}
RANGES = {
    "construct_split_option_values": (OPTION_VALUES, OPTION_VALUES_READY),
    "split_scheduler": (SCHEDULE, 0x37BCC1),
    "calculate_and_dispatch_function_batches": (DISPATCH, 0x320D27),
    "calculate_function_weight": (0x320D30, 0x320DC2),
    "sum_function_weights": (0x320DD0, 0x320F4D),
    "run_function_range": (RUN_JOB_RANGE, 0x3210FF),
    "initialize_split_callback": (0x3802A0, 0x3802B6),
    "invoke_split_callback": (0x3802F0, 0x380300),
    "split_skip_predicate": (0x3326C0, 0x3326D7),
    "release_skip_callback": (0x28D1D0, 0x28D1DF),
    "release_split_callback": (0x28D4B0, 0x28D4BF),
    "release_cold_or_all_strategy": (0x28ED40, 0x28ED61),
    "release_random_strategy": (0x2A9230, 0x2A9251),
    "release_profile_strategy": (0x37F070, 0x37F0F3),
    "release_partial_profile_strategy": (0x37F680, 0x37F6FD),
    "release_call_index": (0x37BF10, 0x37BFCA),
    "release_event_name": (0x273C50, 0x273CA8),
    "kernel_diagnostic_stream": (0x2D2AA0, 0x2D2AA8),
}
DATA = ((0x1902A30, 0x1902A40), (0x1F042C0, 0x1F042CE), (0x1753750, 0x1753760), (0x1FC6040, 0x1FC609D))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, operand, target in (
        (0x37B754, 0, SPLIT_ENABLED), (0x37B790, 1, SPLIT_STRATEGY), (0x37B8AB, 1, STRATEGIES["cdsplit"]),
        (0x37B97B, 0, REORDER), (0x37B9E2, 1, BATCHES), (0x320915, 0, NO_THREADS), (0x320962, 1, THREADS),
    ):
        assert rip_target(instructions[site], operand) == target
    for site, mnemonic, operands in (
        (0x37B788, "movzx", "edx, byte ptr [r8 + 0x424]"), (0x37B902, "call", "0x37c0a0"),
        (0x37B90A, "call", "0x37ca90"), (0x37B996, "mov", "byte ptr [r14 + 0x425], sil"),
        (0x37BA82, "call", "0x3208d0"), (0x320A59, "mov", "eax, dword ptr [rdi + 0x410]"),
        (0x320B1C, "call", "0x321100"), (0x320CD3, "call", "0x320f50"), (0x3802FB, "jmp", "0x37a1f0"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, strategy_tables=STRATEGIES,
                synthetic_inputs=["function tree and parent pass eligibility", "profile preparation and per-function split workers",
                                  "thread pool submissions replayed inline", "options, logging and runtime allocation"])


class SplitSchedulerProbe(FunctionOrderProbe):
    def __init__(self, image):
        super().__init__(image)
        services = {BASELINE: self.prepare_baseline, BUILD_CALL_INDEX: self.build_calls, SPLIT: self.run_worker,
                    SUBMIT: self.submit, LOG_INIT: self.open_scope, LOG_CLOSE: self.close_scope,
                    RELEASE_ALIGNED: self.release, WRITE_MESSAGE: self.write_message, KERNEL_EXIT: self.exit_kernel_error}
        map_ranges(self.machine, image, (*RANGES.values(), *((site, site + 1) for site in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, (*DATA, *((table, table + n * 8) for table, n in TABLES.items())),
                   UC_PROT_READ, reuse_pages=True)
        for table, n in TABLES.items():
            pointers = struct.unpack(f"<{n}Q", read_rva(image, table, n * 8))
            self.put(table, f"{n}Q", *(pointer - image.OPTIONAL_HEADER.ImageBase for pointer in pointers))
        self.machine.mem_map(ARENA, 0x2000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        options = (THREADS, BATCHES, THREAD_POOL, REORDER_OPTION, SEED, SPLIT_ENABLED, SPLIT_STRATEGY, REORDER)
        for page in {option & -0x1000 for option in options}:
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for site, callback in (*services.items(), *zip(CALLBACKS, (self.allow, self.wait, self.configure), strict=True)):
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)
        self.machine.hook_add(UC_HOOK_CODE, self.record_dispatch, begin=DISPATCH, end=DISPATCH)
        for pointer, slot, target in ((PASS, 0, ALLOW), (POOL, 0x18, WAIT), (OPTION, 0x10, CONFIGURE)):
            self.put(pointer, "Q", pointer + 0x40)
            self.put(pointer + 0x40 + slot, "Q", target)
        self.put(CONTEXT + 0x410, "2Q", LOG, LOG)
        self.put(THREAD_POOL, "Q", POOL)
        self.put(REORDER_OPTION, "Q", OPTION)

    def registered_options(self):
        self.machine.reg_write(UC_X86_REG_RSP, self.stack_pointer)
        self.machine.emu_start(OPTION_VALUES, OPTION_VALUES_READY, count=200)
        assert self.machine.reg_read(UC_X86_REG_RIP) == OPTION_VALUES_READY
        frame = self.machine.reg_read(UC_X86_REG_RBP)
        entries = []
        for offset in (-0x90, 0x20, 0xD0, 0x180, 0x230):
            name, length, value, description, description_length = self.get(frame + offset, "QQI4xQQ")
            entries.append((value, read_rva(self.image, name, length).decode("ascii"),
                            read_rva(self.image, description, description_length).decode("ascii")))
        assert tuple((value, name) for value, name, _ in entries) == tuple(enumerate(STRATEGIES))
        return entries

    def prepare_baseline(self, uc, address, size, data):
        strategy = uc.reg_read(UC_X86_REG_RCX)
        assert self.get(strategy, "2Q") == (STRATEGIES["cdsplit"], CONTEXT)
        assert self.get(strategy + 0x10, "17Q") == (0,) * 17
        self.preparation.append("baseline")

    def build_calls(self, uc, address, size, data):
        strategy = uc.reg_read(UC_X86_REG_RCX)
        assert self.get(strategy, "2Q") == (STRATEGIES["cdsplit"], CONTEXT)
        self.preparation.append("calls")

    def configure(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == OPTION and self.get(uc.reg_read(UC_X86_REG_RDX), "B") == (1,)
        self.reorder_writes += 1

    def record_dispatch(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == CONTEXT and uc.reg_read(UC_X86_REG_RDX) == 4
        stack = uc.reg_read(UC_X86_REG_RSP)
        name, serial, batches = self.get(stack + 0x28, "QB7xI")
        assert self.get(name + 0x10, "2Q") == (14, 15) and bytes(uc.mem_read(name, 14)) == b"SplitFunctions"
        callback = uc.reg_read(UC_X86_REG_R8)
        strategy = self.get(self.get(callback + 0x10, "Q")[0], "Q")[0]
        table, = self.get(strategy, "Q")
        self.dispatches.append((next(mode for mode, pointer in STRATEGIES.items() if pointer == table), bool(serial), batches))

    def allow(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == PASS
        number = self.positions[uc.reg_read(UC_X86_REG_RDX) - 0x28]
        uc.reg_write(UC_X86_REG_RAX, self.jobs[number][1])

    def run_worker(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == PASS
        function, strategy = (uc.reg_read(register) for register in (UC_X86_REG_RDX, UC_X86_REG_R8))
        table, = self.get(strategy, "Q")
        seed = self.get(strategy + 8, "I")[0] if table in (STRATEGIES["random2"], STRATEGIES["randomN"]) else None
        self.workers.append((self.positions[function - 0x28], table, seed))

    def submit(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == POOL and uc.reg_read(UC_X86_REG_R9) == 0
        task = uc.reg_read(UC_X86_REG_R8)
        name, predicate, worker, end, start = self.get(task + 8, "5Q")
        assert self.get(task + 0x38, "Q") == (task,)
        self.batches.append((self.positions[start], self.positions[end]))
        self.put(uc.reg_read(UC_X86_REG_RDX), "Q", 0)
        self.put(SYNC_RANGE, "3Q", name, predicate, worker)
        for register, value in ((UC_X86_REG_RCX, SYNC_RANGE), (UC_X86_REG_RDX, start), (UC_X86_REG_R8, end)):
            uc.reg_write(register, value)
        uc.reg_write(UC_X86_REG_RIP, RUN_JOB_RANGE)

    def wait(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == POOL
        self.waits += 1

    def open_scope(self, uc, address, size, data):
        self.scopes += 1

    def close_scope(self, uc, address, size, data):
        self.closed_scopes += 1

    def write_message(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == LOG
        self.message = self.image.get_string_at_rva(uc.reg_read(UC_X86_REG_RDX)).decode("ascii")
        uc.reg_write(UC_X86_REG_RAX, LOG)

    def exit_kernel_error(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == 1
        self.kernel_exit = True
        uc.reg_write(UC_X86_REG_RIP, RETURN)

    def schedule(self, jobs, enabled, mode, order_finalized, kernel, reserved, no_threads, seed, threads, target):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.workers, self.preparation, self.dispatches, self.batches = [], [], [], []
        self.waits = self.reorder_writes = self.scopes = self.closed_scopes = 0
        self.jobs, self.kernel_exit, self.message = jobs, False, ""
        header = self.reserve((len(jobs) + 1) * 0x500)
        nodes = put_address_tree(self, header, ((0x1000 + number * 0x100, 0) for number in range(len(jobs))), stride=0x500)
        self.positions = {pointer - 0x28: i for i, pointer in enumerate(nodes.values())} | {header: len(jobs)}
        for function, (blocks, _) in zip(nodes.values(), jobs, strict=True):
            self.put(function + 0x3E8, "I", blocks)
        self.put(CONTEXT + 0xB0, "2Q", header, len(jobs))
        self.put(CONTEXT + 0x420, "B3xBB", kernel, order_finalized, False)
        self.put(CONTEXT + 0x598, "2Q", ARENA, ARENA + (8 if reserved else 0))
        self.put(LOG + 0x18, "2Q", ARENA + 0x2000, ARENA + 0x1800)
        self.put(RESULT, "Q", 1)
        self.put(PASS + 0x10, "2Q", 0, 0)
        for address, value, encoding in ((SPLIT_ENABLED, enabled, "B"), (SPLIT_STRATEGY, mode, "B"), (REORDER, 0, "B"),
                                         (NO_THREADS, no_threads, "B"), (SEED, seed, "I"), (THREADS, threads, "I"),
                                         (BATCHES, target, "I")):
            self.put(address, encoding, value)
        result = self.call(SCHEDULE, ((UC_X86_REG_RCX, PASS), (UC_X86_REG_RDX, RESULT), (UC_X86_REG_R8, CONTEXT)), count=500_000)
        assert self.allocations.keys() == {header}
        assert self.scopes == self.closed_scopes
        if not self.kernel_exit:
            assert result == RESULT and self.get(RESULT, "Q") == (0,)
        return self.get(CONTEXT + 0x425, "B")[0], self.get(REORDER, "B")[0]


def compare(probe):
    fixtures = ((), ((1, True),), ((0, True), (0, False), (0, True)),
                ((3, False), (4, False)), ((12, True), (2, False), (1, True), (7, True), (4, False), (6, True)),
                ((0xFFFFFFF0, True), (32, True), (0xFFFFFFE0, True), (16, True)))
    counts = Counter(cases=0, skipped=0, kernel_errors=0, prepared_profiles=0, forced_serial=0, serial_ranges=0,
                     parallel_batches=0, warm_modes=0, scheduled_functions=0)
    digest = hashlib.sha256()
    for enabled, mode, order_finalized, (kernel, reserved), no_threads, (number, jobs), (seed, threads, target) in product(
        (False, True), range(5), (False, True), ((False, False), (True, False), (True, True)),
        (False, True), enumerate(fixtures), ((42, 2, 3), (0xFFFFFFFF, 3, 2)),
    ):
        error = enabled and kernel and not reserved
        strategy = select_split_strategy(enabled and not error, mode, order_finalized)
        serial = mode in (2, 3)
        executed = strategy is not None
        warm = executed and mode == 1
        actual = probe.schedule(jobs, enabled, mode, order_finalized, kernel, reserved, no_threads, seed, threads, target)
        assert probe.kernel_exit == error and actual == (warm, warm) and probe.reorder_writes == int(warm)
        if error:
            assert probe.message == "BOLT-ERROR: split functions require reserved space in the Linux kernel binary\n"
        assert probe.dispatches == ([(strategy, serial, target)] if executed else [])
        assert probe.preparation == (["baseline", "calls"] if strategy == "cdsplit" else [])
        state = (seed % SPLIT_RANDOM_MODULUS or 1) if serial else None
        expected_workers = [(i, STRATEGIES[strategy], state) for i, (_, allowed) in enumerate(jobs) if allowed and executed]
        assert probe.workers == expected_workers, (mode, jobs, no_threads, strategy, probe.workers)
        parallel = bool(jobs and executed and not (no_threads or serial))
        expected_batches = partition_split_work(tuple(length if allowed else 0 for length, allowed in jobs), threads, target) if parallel else ()
        assert tuple(probe.batches) == expected_batches and probe.waits == int(parallel)
        assert probe.scopes == (len(expected_batches) if parallel else int(bool(jobs and executed)))
        counts.update(cases=1, skipped=not executed and not error, kernel_errors=error, prepared_profiles=strategy == "cdsplit",
                      forced_serial=executed and serial, serial_ranges=bool(jobs and executed and not parallel),
                      parallel_batches=len(probe.batches), warm_modes=warm, scheduled_functions=len(probe.workers))
        digest.update(json.dumps((enabled, mode, order_finalized, kernel, reserved, no_threads, number, seed, threads, target,
                                  error, actual, probe.preparation, probe.dispatches, probe.batches, probe.workers)).encode())
    return dict(**counts, result_sha256=digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.dll.read_bytes()
    digest = hashlib.sha256(binary).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=binary, fast_load=True)
    evidence = observe(args.dll, image)
    probe = SplitSchedulerProbe(image)
    options = [dict(value=value, name=name, description=description) for value, name, description in probe.registered_options()]
    result = dict(sha256=digest, **evidence, registered_options=options, comparison=compare(probe))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
