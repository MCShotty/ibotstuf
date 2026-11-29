"""Replay the PeekCmpxchg backedge threshold and dataflow worklist limit."""

import argparse
from collections import Counter
from dataclasses import replace
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_RBP, UC_X86_REG_RIP, UC_X86_REG_RSP

from ibot.reference.control_flow import UNKNOWN_COUNT
from .audit_intel_icp_index_vector import IMMEDIATE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_peek_cmpxchg_candidates import compare_exchange, inst
from .audit_intel_peek_cmpxchg_loops import GRAPHS, PeekCmpxchgLoopProbe, comparison_input
from .audit_intel_x86_shortening import map_ranges


MIN_COUNT, MAX_ITERATIONS = 0x215B960, 0x21D5C08
CHECK, ADMITTED, SKIPPED = 0x34F440, 0x34F468, 0x34FBCC
WORKLIST, VISIT, FINISHED = 0x350DA0, 0x350DFF, 0x351271
NEW_MIN, NEW_MAX = (0x2100FE, 0x21010D), (0x2323BB, 0x2323C5)
ARENA, QUEUE, METADATA, FRAME = (0x5E01000 + offset for offset in (0, 0x100, 0x200, 0x800))
RANGES = {
    "name_loop_backedge_option": (0x21013E, 0x21014A),
    "name_profiled_dataflow_option": (0x232386, 0x232392),
    "initialize_loop_backedge_threshold": NEW_MIN,
    "initialize_profiled_dataflow_limit": NEW_MAX,
    "check_loop_backedge_count": (CHECK, ADMITTED),
    "pop_profiled_dataflow_position": (WORKLIST, VISIT),
    "store_profiled_dataflow_completion": (0x351267, FINISHED),
    "leave_when_iteration_limit_is_exhausted": (0x3512AB, 0x3512AF),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(instructions[0x21013E], 1)) == b"ibt-peek-cmpxchg-min-exec-count"
    assert image.get_string_at_rva(rip_target(instructions[0x232386], 1)) == b"ibt-profiled-dfa-default-max-iterations"
    for site, operand, target in ((0x210107, 0, MIN_COUNT), (CHECK, 1, MIN_COUNT),
                                  (0x2323BB, 0, MAX_ITERATIONS), (0x350DB3, 1, MAX_ITERATIONS)):
        assert rip_target(instructions[site], operand) == target
    for site, mnemonic, operands in (
        (0x34F44E, "mov", "rdx, qword ptr [rax + 0x98]"), (0x34F459, "je", "0x34fbcc"),
        (0x34F462, "jb", "0x34fbcc"), (0x350DB9, "jae", "0x3512ab"),
        (0x350DCC, "mov", "dword ptr [r14], eax"), (0x35126D, "mov", "byte ptr [r14 + 4], al"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, fixtures=["natural-loop counts from native screening of one locked site",
                                         "initial pending deque, visited count and analysis object",
                                         "original gate and worklist boundary with emulated memory"])


class PeekCmpxchgProfileProbe(PeekCmpxchgLoopProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, tuple(RANGES.values()), UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for address in (ARENA, MIN_COUNT & -0x1000, MAX_ITERATIONS & -0x1000):
            protection = UC_PROT_READ | UC_PROT_WRITE
            if any(start <= address <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_protect(address, 0x1000, protection)
            else:
                self.machine.mem_map(address, 0x1000, protection)
        for (entry, end), option, expected in ((NEW_MIN, MIN_COUNT, 0), (NEW_MAX, MAX_ITERATIONS, 1 << 24)):
            self.put(option, "I", 0xFFFFFFFF)
            self.machine.emu_start(entry, end, count=4)
            assert self.machine.reg_read(UC_X86_REG_RIP) == end
            assert self.get(option, "I") == (expected,)

    def check_count(self, loop_record, threshold, accepted):
        self.put(MIN_COUNT, "I", threshold)
        self.machine.reg_write(UC_X86_REG_R13, loop_record)
        stop = ADMITTED if accepted else SKIPPED
        self.machine.ctl_flush_tb()
        self.machine.emu_start(CHECK, stop, count=12)
        assert self.machine.reg_read(UC_X86_REG_RIP) == stop

    def check_worklist(self, count, capacity, cursor, visited, limit):
        entries = tuple((0x120000 + 0x1000 * i, 0x500000 + 0x40 * i) for i in range(capacity))
        for i, pair in enumerate(entries):
            self.put(QUEUE + 16 * i, "2Q", *pair)
            self.put(QUEUE + 0x80 + 8 * i, "Q", QUEUE + 16 * i)
        self.put(METADATA, "IB", visited, 0xA5)
        self.put(MAX_ITERATIONS, "I", limit)
        self.put(FRAME - 0x70, "4Q", QUEUE + 0x80, capacity, cursor, count)
        self.put(FRAME - 0x10, "2Q", 0, 0)
        for register, value in ((UC_X86_REG_RBP, FRAME), (UC_X86_REG_R14, METADATA), (UC_X86_REG_R13, 0)):
            self.machine.reg_write(register, value)
        visit = count != 0 and visited < limit
        stop = VISIT if visit else FINISHED
        self.machine.ctl_flush_tb()
        self.machine.emu_start(WORKLIST, stop, count=40)
        assert self.machine.reg_read(UC_X86_REG_RIP) == stop
        assert self.get(METADATA, "IB") == (visited + visit, 0xA5 if visit else int(count == 0))
        assert self.get(FRAME - 0x58, "Q") == (count - visit,)
        expected_cursor = cursor
        if visit:
            expected_cursor = cursor + 1 if count > 1 else 0
        assert self.get(FRAME - 0x60, "Q") == (expected_cursor,)
        assert self.get(FRAME - 0x10, "2Q") == (entries[cursor % capacity] if visit else (0, 0))
        return "visit" if visit else ("complete" if count == 0 else "limit")


def compare(image):
    probe = PeekCmpxchgProfileProbe(image)
    links = GRAPHS["self_loop"]
    layout = tuple(range(len(links)))
    lock = inst("LOCK_PREFIX")
    site = compare_exchange(64, 51, 0, 1, (IMMEDIATE, 8), 0, 56)
    counts = (0, 1, 99, 100, 101, 0xFFFFFFFE, 0xFFFFFFFF, 1 << 32, UNKNOWN_COUNT)
    totals = Counter()
    for raw_count, profiled in product(counts, (False, True)):
        graph, blocks, entry, quality = comparison_input(links, layout, ("nominal", 1000, 1.0))
        loop = graph.blocks[1]
        backedge, exit_edge = loop.successors
        loop = replace(loop, successors=(replace(backedge, samples=raw_count), exit_edge))
        graph = replace(graph, blocks=(graph.blocks[0], loop, graph.blocks[2]))
        profile = graph, blocks, entry if profiled else UNKNOWN_COUNT, quality
        analysis, _, selected, _ = probe.group(links, layout, ((), (lock, site), ()), profile)
        assert selected == {1: (1, 1)}
        stack = probe.machine.reg_read(UC_X86_REG_RSP)
        record, = probe.live_entries(stack + 0x50, 0x50).values()
        actual_count = analysis.roots[0].counts[0]
        assert actual_count == (raw_count if profiled else UNKNOWN_COUNT)
        for threshold in (0, 1, 100, 0xFFFFFFFF):
            allowed = threshold == 0 or actual_count != UNKNOWN_COUNT and actual_count >= threshold
            probe.check_count(record, threshold, allowed)
            totals["threshold_admitted" if allowed else "threshold_skipped"] += 1
    for size, cursor, visited, limit in product((0, 1, 3), (0, 1, 7), (0, 1, 0xFFFFFFFE, 0xFFFFFFFF),
                                                (0, 1, 2, 1 << 24, 0xFFFFFFFF)):
        result = probe.check_worklist(size, 4, cursor, visited, limit)
        totals[f"worklist_{result}"] += 1
    return dict(default_backedge_threshold=0, default_iteration_limit=1 << 24, **totals)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
