"""Replay Intel's jump-table candidate profiling, grouping, and ordering."""

import argparse
from bisect import bisect_right
from collections import defaultdict
import hashlib
from itertools import product
import json
from pathlib import Path
from random import Random
from typing import NamedTuple

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE

from ibot.reference.promotion import TargetProfile, frequency_prefix
from .audit_intel_icp_call_candidates import (
    BLOCK, CALLER_SYMBOL, CANDIDATE_SIZE, FUNCTION, HEAP, ORIGINAL_CALLS, RANGES as CALL_RANGES, SOURCE, SYMBOL, VECTOR,
    CallCandidateProbe,
)
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER
from .audit_intel_icp_jump_cfg import LOOKUP_EDGE
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_targets import TargetSelectorProbe
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target


JUMP_TARGETS = 0x2208340
AFTER_SYMBOL_SORT, AFTER_GROUPING = 0x353062, 0x353256
SORT_SYMBOLS = 0x3611B0
COPY_BYTES = 0x172C760
RANGES = {
    "collect_jump_table_candidates": (0x352DDA, 0x35313B),
    "function_symbol": (0x11DA90, 0x11DE4B),
    "function_end_symbol": (0x352910, 0x352A19),
    "find_subtable_range": (0x577270, 0x57743B),
    "lookup_successor_profile": LOOKUP_EDGE,
    "append_jump_candidate": (0x35FFD0, 0x3601C3),
    "allocate_first_index": (0x360FC0, 0x36107C),
    "compare_unequal_index_words": (0x172C71E, 0x172C727),
    "append_repeated_indices": (0x35FBC0, 0x35FE20),
    "copy_index_storage": (0x352520, 0x352662),
    "sort_by_symbol": (SORT_SYMBOLS, 0x3613D8),
    "symbol_insertion_sort": (0x361BE0, 0x362033),
    "symbol_partition": (0x3622F0, 0x362B54),
    "symbol_median_of_three": (0x364C90, 0x364D5A),
    "swap_symbol_rows": (0x3632B0, 0x363331),
    "fallback_symbol_heap": (0x362040, 0x3622EB),
    "rebuild_symbol_heap": (0x364B20, 0x364C89),
    "replace_symbol_heap_front": (0x3630E0, 0x3632A4),
}
DATA = 0x4300000
TABLE, TABLE_TREE, LABEL_TREE, LABEL_ROWS, DENSE_MAP, SUCCESSORS, PROFILES, END_SYMBOLS, OPERANDS = (
    DATA + offset for offset in (0, 0x200, 0x400, 0x800, 0x1000, 0x1400, 0x1800, 0x2000, 0x2100)
)
TABLE_BASE = 0x4400000
SYMBOLS = (0x4500000, 0x4500100, 0x4500200, 0x4500400)
TERMINATORS = (0x4500800, 0x4500900)
TARGET_BLOCKS = (0x4600000, 0x4601000, 0x4602000, 0x4602000)
EDGE_PROFILES = (
    (TARGET_BLOCKS[0], 64, 12), (TARGET_BLOCKS[1], 30, 10),
    (TARGET_BLOCKS[2], 30, 13), (TARGET_BLOCKS[0], 255, 50),
)


class Group(NamedTuple):
    symbol: int
    count: int
    misses: int
    indices: tuple[int, ...]


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, {
        **RANGES, "jump_target_option": (0x2114D8, 0x21151F),
    })
    assert image.get_string_at_rva(rip_target(instructions[0x2114D8], 1)) == b"icp-jump-tables-targets"
    assert rip_target(instructions[0x352DDA], 0) == rip_target(instructions[0x211518], 0) == JUMP_TARGETS
    assert instructions[0x211518].operands[1].imm == 1
    for site, mnemonic, operands in (
        (0x352DE3, "cmp", "byte ptr [rax + 0x80], 1"), (0x352E1F, "call", "0x577270"),
        (0x352F27, "je", "0x353007"), (0x352F35, "call", "0x352910"), (0x352F3D, "je", "0x353007"),
        (0x352F58, "call", "0x2c4300"), (0x352F64, "sub", "rsi, qword ptr [rsp + 0x60]"),
        (0x35305D, "call", "0x3611b0"), (0x353097, "jne", "0x3530b7"),
        (0x3530B0, "call", "0x35fbc0"), (0x3530E1, "call", "0x352520"),
        (0x5772B8, "sub", "rsi, qword ptr [rcx + 0x30]"), (0x5773D1, "cmp", "rsi, rcx"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, default_jump_table_targets=True, copy_shim=COPY_BYTES,
                synthetic_inputs=["registered jump table and labels", "decoded branch", "CFG successor profiles",
                                  "entry and end symbols", "runtime allocation and memory movement"])


class JumpCandidateProbe(CallCandidateProbe):
    code_ranges = {**CALL_RANGES, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(DATA, 0x3000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(JUMP_TARGETS & -0x1000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(COPY_BYTES, b"\xc3")
        for address, callback in (
            (COPY_BYTES, self.copy_bytes), (AFTER_SYMBOL_SORT, self.note_symbol_sort),
            (AFTER_GROUPING, self.note_grouping),
        ):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)
        self.put(FUNCTION + 0x38, "I", 1)
        self.put(FUNCTION + 0x3A8, "Q", TABLE_TREE)
        self.put(FUNCTION + 0x440, "QII", END_SYMBOLS, len(TERMINATORS), len(TERMINATORS))
        self.put(END_SYMBOLS, "2Q", *TERMINATORS)
        self.put(SYMBOL, "Q", CALLER_SYMBOL)
        self.put(TABLE + 0x30, "Q", TABLE_BASE)
        self.put(TABLE + 0xB8, "Q", LABEL_TREE)
        put_address_tree(self, TABLE_TREE, ((TABLE_BASE, TABLE),))
        self.seed_profile()

    def seed_profile(self, symbols=SYMBOLS, target_blocks=TARGET_BLOCKS, profiles=EDGE_PROFILES):
        self.symbols = symbols
        empty = (0xFFFFFFFFFFFFF000, 0)
        capacity = 16
        buckets = [empty] * capacity
        self.put(FUNCTION + 0x2A8, "Q", DENSE_MAP)
        self.put(FUNCTION + 0x2B8, "I", capacity)
        for symbol, block in zip(symbols, target_blocks, strict=True):
            index = ((symbol ^ (symbol >> 5)) >> 4) & (capacity - 1)
            step = 1
            while buckets[index] != empty:
                index = (index + step) & (capacity - 1)
                step += 1
            buckets[index] = symbol, block
        self.put(DENSE_MAP, f"{2 * capacity}Q", *(word for bucket in buckets for word in bucket))
        count = len(profiles)
        self.put(BLOCK + 0x28, "QIIQII", SUCCESSORS, count, count, PROFILES, count, count)
        for i, (block, count, misses) in enumerate(profiles):
            self.put(SUCCESSORS + 8 * i, "Q", block)
            self.put(PROFILES + 16 * i, "2Q", count, misses)

    def candidates(self):
        result = []
        for caller, unused, symbol, address, misses, count, lo, hi, cap in self.candidate_records():
            assert (caller, unused, address) == (CALLER_SYMBOL, 0, 0) and symbol in self.symbols
            assert 0 < lo < hi <= cap and (hi - lo) % 8 == 0
            result.append(Group(symbol, count, misses, self.get(lo, f"{(hi - lo) // 8}Q")))
        return tuple(result)

    def note_symbol_sort(self, uc, address, size, data):
        self.by_symbol = self.candidates()

    def note_grouping(self, uc, address, size, data):
        self.grouped = self.candidates()

    def collect_table(self, labels, boundaries, reference_offset, pic, option, original_calls, *, table_address=TABLE_BASE, transfer=None):
        self.by_symbol, self.grouped = (), ()
        self.put(JUMP_TARGETS, "B", option)
        self.put(ORIGINAL_CALLS, "B", original_calls)
        width = 4 if pic else 8
        self.put(TABLE + 0x30, "Q", table_address)
        put_address_tree(self, TABLE_TREE, ((table_address, TABLE),))
        self.put(TABLE + 0x70, "QQB", width, width, pic)
        self.put(TABLE + 0x88, "6Q", LABEL_ROWS, LABEL_ROWS + 8 * len(labels), LABEL_ROWS + 8 * len(labels), 0, 0, 0)
        self.put(LABEL_ROWS, f"{len(labels)}Q", *labels)
        put_address_tree(self, LABEL_TREE, ((offset * width, 0) for offset in boundaries))
        self.put(TABLE + 0xC0, "Q", len(boundaries))
        if transfer is None:
            table_annotation = (3 << 56) | (table_address + reference_offset)
            transfer = 0x7A7, 0, 0x1234, ((REGISTER, 0x33), (MARKER, 0), (IMMEDIATE, table_annotation))
        opcode, flags, location, operands = transfer
        self.put(SOURCE, "IIQQII", opcode, flags, location, OPERANDS, len(operands), len(operands))
        for i, operand in enumerate(operands):
            self.put(OPERANDS + i * 16, "B7xQ", *operand)
        self.run_collection()
        result = self.candidates()
        assert self.sorted_candidates == (None if pic and not option else result)
        assert len(self.allocations) == len(result) + int(bool(result))
        return result

    def sort_with_exhausted_budget(self, rows):
        end = HEAP + CANDIDATE_SIZE * len(rows)
        self.put(VECTOR, "3Q", HEAP, end, end)
        self.allocations = {}
        for i, row in enumerate(rows):
            pointer = end + 8 * i
            self.put(pointer, "Q", row.indices[0])
            self.put(HEAP + CANDIDATE_SIZE * i, "9Q", CALLER_SYMBOL, 0, row.symbol, 0,
                     row.misses, row.count, pointer, pointer + 8, pointer + 8)
            self.allocations[pointer] = 8
        self.invoke(SORT_SYMBOLS, HEAP, end, 0, 0)
        assert len(self.allocations) == len(rows)
        return self.candidates()


def reference_rows(labels, boundaries, offset, width):
    index = bisect_right(boundaries, offset // width) - 1
    begin = boundaries[index]
    end = boundaries[index + 1] if index + 1 < len(boundaries) else len(labels)
    symbol_blocks = dict(zip(SYMBOLS, TARGET_BLOCKS))
    profiles = {block: (count, misses) for block, count, misses in reversed(EDGE_PROFILES)}
    return tuple(Group(label, *profiles[symbol_blocks[label]], (i,)) for i, label in enumerate(labels[begin:end])
                 if label not in TERMINATORS)


def reference_symbol_order(rows, budget):
    rows = list(rows)

    def key(index):
        return rows[index].symbol

    def swap(left, right):
        rows[left], rows[right] = rows[right], rows[left]

    def median_three(first, middle, last):
        if key(middle) < key(first):
            swap(first, middle)
        if key(last) < key(middle):
            swap(last, middle)
            if key(middle) < key(first):
                swap(first, middle)

    def partition(begin, end):
        middle = begin + (end - begin) // 2
        last = end - 1
        if last - begin > 40:
            step = (end - begin) // 8
            median_three(begin, begin + step, begin + 2 * step)
            median_three(middle - step, middle, middle + step)
            median_three(last - 2 * step, last - step, last)
            median_three(begin + step, middle, last - step)
        else:
            median_three(begin, middle, last)
        pivot = key(middle)
        equal_begin, equal_end = middle, middle + 1
        while equal_begin > begin and key(equal_begin - 1) == pivot:
            equal_begin -= 1
        while equal_end < end and key(equal_end) == pivot:
            equal_end += 1

        left, right = equal_begin, equal_end
        while True:
            while right < end and key(right) >= pivot:
                if key(right) == pivot:
                    swap(equal_end, right)
                    equal_end += 1
                right += 1
            while left > begin and key(left - 1) <= pivot:
                if key(left - 1) == pivot:
                    equal_begin -= 1
                    swap(equal_begin, left - 1)
                left -= 1
            if left == begin and right == end:
                return equal_begin, equal_end
            if left == begin:
                if equal_end != right:
                    swap(equal_begin, equal_end)
                swap(equal_begin, right)
                equal_begin += 1
                equal_end += 1
                right += 1
            elif right == end:
                left -= 1
                equal_begin -= 1
                equal_end -= 1
                swap(left, equal_begin)
                swap(equal_begin, equal_end)
            else:
                left -= 1
                swap(left, right)
                right += 1

    def fill_heap_slot(begin, hole, end, row):
        origin = hole
        while begin + 2 * (hole - begin) + 1 < end:
            child = begin + 2 * (hole - begin) + 1
            if child + 1 < end and key(child + 1) >= key(child):
                child += 1
            rows[hole] = rows[child]
            hole = child
        while hole > origin:
            parent = begin + (hole - begin - 1) // 2
            if key(parent) >= row.symbol:
                break
            rows[hole] = rows[parent]
            hole = parent
        rows[hole] = row

    def sort(begin, end, remaining):
        if end - begin <= 32:
            rows[begin:end] = sorted(rows[begin:end], key=lambda row: row.symbol)
        elif remaining:
            lo, hi = partition(begin, end)
            budget_after_partition = remaining // 2 + remaining // 4
            sort(begin, lo, budget_after_partition)
            sort(hi, end, budget_after_partition)
        else:
            for hole in range(begin + (end - begin) // 2 - 1, begin - 1, -1):
                fill_heap_slot(begin, hole, end, rows[hole])
            for last in range(end - 1, begin, -1):
                tail, rows[last] = rows[last], rows[begin]
                fill_heap_slot(begin, begin, last, tail)

    sort(0, len(rows), budget)
    return tuple(rows)


def reference_grouped(rows):
    grouped = defaultdict(list)
    for symbol, count, misses, indices in rows:
        grouped[(symbol, count, misses)].extend(indices)
    return tuple(Group(symbol, count, misses, tuple(indices)) for (symbol, count, misses), indices in grouped.items())


def reference_ranking(groups):
    return tuple(sorted(groups, key=lambda row: (-row.count, len(row.indices), -row.misses)))


def compare(image):
    probe = JumpCandidateProbe(image)
    a, b, c, d = SYMBOLS
    end, cold_end = TERMINATORS
    labels = (a, end, b, c, a, a, cold_end, b, d, a)
    counts = dict(admission_and_subtables=0, small_grouping=0, large_grouping=0, heap_fallback=0, symbol_rows_compared=0)
    samples = {}

    def check_order(labels, boundaries, offset, width, final):
        source = reference_rows(labels, boundaries, offset, width)
        ordered = reference_symbol_order(source, len(source))
        groups = reference_grouped(ordered)
        assert probe.by_symbol == ordered and probe.grouped == groups
        assert final == reference_ranking(groups)
        counts["symbol_rows_compared"] += len(source)

    for pic, option, original_calls, (boundaries, index) in product(
        (False, True), (False, True), (False, True), (((0,), 0), ((0, 3, 7), 0), ((0, 3, 7), 3), ((0, 3, 7), 7)),
    ):
        width = 4 if pic else 8
        offset = index * width + width - 1
        final = probe.collect_table(labels, boundaries, offset, pic, option, original_calls)
        if pic and not option:
            assert not final and not probe.by_symbol and not probe.grouped
        else:
            check_order(labels, boundaries, offset, width, final)
            if (pic, option, original_calls, boundaries, index) == (True, True, False, (0, 3, 7), 3):
                samples["pic_subtable_at_index_three"] = final
        counts["admission_and_subtables"] += 1

    patterns = ((d, a, b, c, d, a, c, a, b), (a,), (a, a, b, b, c, c, d, d), (a, d, c, b, d, c), (d, c, b, a))
    for length, pattern, reverse in product((32, 33, 34, 40, 41, 42, 43, 65, 96, 129, 210), patterns, (False, True)):
        labels = tuple(pattern[i % len(pattern)] for i in range(length))
        if reverse:
            labels = labels[::-1]
        final = probe.collect_table(labels, (0,), 0, False, True, False)
        check_order(labels, (0,), 0, 8, final)
        if length == 34 and pattern == patterns[0] and not reverse:
            samples["large_symbol_sort_indices"] = probe.grouped
        counts["small_grouping" if length <= 32 else "large_grouping"] += 1
    random = Random(12345)
    for length in range(33, 130):
        labels = tuple(random.choices(SYMBOLS, k=length))
        final = probe.collect_table(labels, (0,), 0, False, True, False)
        check_order(labels, (0,), 0, 8, final)
        counts["large_grouping"] += 1

    for length, pattern in product((33, 34, 65), patterns[:3]):
        labels = tuple(pattern[i % len(pattern)] for i in range(length))
        rows = reference_rows(labels, (0,), 0, 8)
        assert probe.sort_with_exhausted_budget(rows) == reference_symbol_order(rows, 0)
        counts["heap_fallback"] += 1

    final = probe.collect_table((a, b, d, a, c), (0,), 0, False, True, False)
    targets = tuple(TargetProfile(group.count, group.misses, len(group.indices)) for group in final)
    total = sum(profile.count for profile in targets)
    selector = TargetSelectorProbe(image)
    for by_target in (True, False):
        prefix = selector.frequency(targets, total, len(targets), 5, 30, by_target)
        assert prefix == frequency_prefix(targets, total, len(targets), 5, 30, by_target=by_target)
        assert (total, prefix.length) == (154, 4 if by_target else 0)
        samples[f"frequency_prefix_by_target_{int(by_target)}"] = dict(total=total, length=prefix.length, misses=prefix.misses)
    return dict(**counts, prefix_handoffs=2, samples=samples)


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
