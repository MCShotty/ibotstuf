"""Replay baseline layout measurement and caching for Intel's cdsplit strategy."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_splitting import profile_split_block_cache, profile_split_layout_eligible
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_split_fragment_emission import ALIGN_BLOCKS
from .audit_intel_split_pipeline import CONTEXT, SplitMeasurementProbe, expected_measurement
from .audit_intel_split_profile_callers import ENUMERATE, QUALITY_ONE, write_function_list
from .audit_intel_split_profile_measurement import STRATEGY, put_profile_split_cache
from .audit_intel_x86_shortening import map_ranges


BASELINE = 0x37C0A0
CACHE_OFFSETS = (0x20, 0x38, 0x50)
EMPTY_KEY = 0xFFFFFFFFFFFFF000
RANGES = {"measure_and_cache_baseline_layout": (BASELINE, 0x37CA76)}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x37C111], 1) == QUALITY_ONE
    for site, mnemonic, operands in (
        (0x37C0C2, "call", "0x2fff40"), (0x37C123, "cmp", "dword ptr [rbx + 0x290], -1"),
        (0x37C130, "cmp", "qword ptr [rbx + 0x1a8], -1"), (0x37C155, "cmp", "dword ptr [rbx + 0x3e8], 0"),
        (0x37C171, "call", "0x300160"), (0x37C23F, "inc", "qword ptr [rsi + 0x10]"),
        (0x37C246, "sub", "esi, dword ptr [rbp + 0x78]"), (0x37C5C8, "mov", "rsi, qword ptr [rsi + 0x18]"),
        (0x37C63C, "cmp", "dword ptr [rbp + 0xbc], 0"), (0x37C845, "add", "qword ptr [rsi + 0x18], rax"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, native_pipeline="split-pipeline.json",
                synthetic_inputs=["function list, decoded blocks and function profile fields",
                                  "empty preallocated order, size and address caches",
                                  "assembler context and section factories", "runtime allocation and byte copy"])


def read_profile_split_cache(probe, pointer):
    storage, count, removed, capacity = probe.get(pointer, "Q3I")
    rows = (probe.get(storage + 16 * slot, "2Q") for slot in range(capacity))
    cache = {block: value for block, value in rows if block != EMPTY_KEY}
    assert not removed and len(cache) == count
    return cache, capacity


class ProfileBaselineProbe(SplitMeasurementProbe):
    maximum_measurements = 8

    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (*RANGES.values(), (ENUMERATE, ENUMERATE + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(STRATEGY, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_write(ENUMERATE, b"\xc3")
        self.machine.hook_add(UC_HOOK_CODE, self.enumerate_functions, begin=ENUMERATE, end=ENUMERATE)
        self.put(STRATEGY + 8, "Q", CONTEXT)

    def enumerate_functions(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == CONTEXT
        self.enumerations += 1
        result = uc.reg_read(UC_X86_REG_RDX)
        write_function_list(self, result, self.function_list)
        uc.reg_write(UC_X86_REG_RAX, result)

    def measure(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == CONTEXT and uc.reg_read(UC_X86_REG_R9) & 0xFF == 1
        assert self.measurements < self.maximum_measurements
        self.measuring_function = uc.reg_read(UC_X86_REG_R8)
        self.prepare_decoded_blocks(self.measuring_function, self.decoded[self.measuring_function])
        self.measurements += 1
        self.pending_result = uc.reg_read(UC_X86_REG_RDX)

    def record_measurement(self, uc, address, size, data):
        self.emitted.append((self.measuring_function, self.read_measurement(self.measuring_function)))

    def read_cache(self, offset):
        cache, capacity = read_profile_split_cache(self, STRATEGY + offset)
        assert capacity == 32
        return cache

    def baseline(self, functions, order, align, first_order, hot_base):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.enumerations, self.measurements, self.emitted = 0, 0, []
        self.decoded = {}
        addresses = tuple(self.reserve(0x500) for _ in functions)
        blocks_by_function = []
        for function, (counts, fragments, decoded, ordinal, samples, quality) in zip(addresses, functions, strict=True):
            self.put(function + 0xA0, "Q", CONTEXT)
            self.put(function + 0x290, "I", ordinal)
            blocks_by_function.append(self.prepare_function(counts, (True,) * len(counts), fragments, samples,
                                                            quality, function=function))
            self.decoded[function] = decoded
        self.function_list = tuple(addresses[i] for i in order)
        self.put(ALIGN_BLOCKS, "B", align)
        self.put(STRATEGY + 0x10, "2Q", first_order, hot_base)
        for offset in CACHE_OFFSETS:
            put_profile_split_cache(self, STRATEGY + offset, (), ())
        self.call(BASELINE, ((UC_X86_REG_RCX, STRATEGY),), count=500_000)
        assert self.enumerations == 1 and self.measurements == len(self.emitted)
        maps = tuple(self.read_cache(offset) for offset in CACHE_OFFSETS)
        assert all(cache.keys() == maps[0].keys() for cache in maps)
        measured = tuple((addresses.index(function), result) for function, result in self.emitted)
        rows = tuple(tuple(tuple(cache[block] for cache in maps) for block in blocks if block in maps[0])
                     for blocks in blocks_by_function)
        assert sum(map(len, rows)) == len(maps[0])
        return measured, rows, self.get(STRATEGY + 0x10, "2Q")


def compare(image):
    probe = ProfileBaselineProbe(image)
    rax = REGISTER, probe.registers["RAX"]
    opcodes = {
        "r": ("RET64", (), 1), "n": ("NOOP", (), 1), "c": ("CFI_INSTRUCTION", ((IMMEDIATE, 0),), 0),
        "a": ("ADD64ri8", (rax, rax, (IMMEDIATE, 7)), 4),
        "w": ("MOV64ri", (rax, (IMMEDIATE, 0x102030405060708)), 10),
    }
    fixtures = (
        ((80, 30, 0, 0), (0, 0, 1, 1), ((1, 0, 0, "wr"), (8, 5, 0, "ar"), (4, 0, 1, "r"), (8, 0, 0, "cr"))),
        ((0, UNKNOWN_COUNT, 50), (0, 0, 0), ((1, 0, 0, "r"), (16, 0, 0, "nwr"), (4, 1, 0, "r"))),
        ((UNKNOWN_COUNT, 12), (0, 1), ((4, 0, 2, "nr"), (1, 0, 0, "wr"))),
        ((), (), ()),
    )
    decoded = tuple(tuple((align, limit, eh, tuple(opcodes[opcode][:2] for opcode in code))
                          for align, limit, eh, code in rows) for _, _, rows in fixtures)
    lengths = tuple(tuple((sum(opcodes[opcode][2] for opcode in code), align, limit, eh)
                          for align, limit, eh, code in rows) for _, _, rows in fixtures)
    totals = Counter(cases=0, measured_functions=0, cached_blocks=0, cold_blocks=0, zero_entry_functions=0,
                     unknown_entry_functions=0, rejected_functions=0, zero_sample_functions=0, wide_addresses=0)
    digest = hashlib.sha256()
    for (gate, (ordinal, samples, quality)), order, align, (first_order, hot_base) in product(
        enumerate(((0, 80, 1.0), (0, 0, 1.0), (0xFFFFFFFF, 80, 1.0), (0, UNKNOWN_COUNT, 1.0),
                   (0, 80, 0.999), (0, 80, float("nan")))),
        ((), (0, 1, 2, 3), (3, 2, 1, 0), (3,), (1, 2, 0)), (False, True),
        ((0, 0), (5, 0x400000000), (UNKNOWN_COUNT - 4, UNKNOWN_COUNT - 16)),
    ):
        functions = tuple((counts, fragments, decoded[i], *profile)
                          for i, ((counts, fragments, _), profile) in enumerate(zip(
                              fixtures, ((ordinal, samples, quality), (1, 0, 1.0), (2, 95, 1.0), (3, 7, 1.0)), strict=True)))
        measured, expected_rows = [], [()] * len(functions)
        order_cursor, hot_cursor = first_order, hot_base
        for i in order:
            counts, fragments, _, fn_ordinal, fn_samples, fn_quality = functions[i]
            if not profile_split_layout_eligible(fn_ordinal, fn_samples, fn_quality, len(counts)):
                totals["rejected_functions"] += 1
                continue
            emission = expected_measurement(fragments, lengths[i], align)
            measured.append((i, emission))
            inputs = tuple((fragment, start, end) for fragment, (start, end) in zip(fragments, emission[2], strict=True))
            expected_rows[i], order_cursor, hot_cursor = profile_split_block_cache(inputs, first_order=order_cursor, hot_base=hot_cursor)
            totals["cold_blocks"] += sum(fragment != 0 for fragment in fragments)
            totals["zero_entry_functions"] += counts[0] == 0
            totals["unknown_entry_functions"] += counts[0] == UNKNOWN_COUNT
            totals["zero_sample_functions"] += fn_samples == 0
        actual = probe.baseline(functions, order, align, first_order, hot_base)
        assert actual == (tuple(measured), tuple(expected_rows), (order_cursor, hot_cursor)), (gate, order, align, actual)
        totals["cases"] += 1
        totals["measured_functions"] += len(measured)
        totals["cached_blocks"] += sum(map(len, expected_rows))
        totals["wide_addresses"] += sum(address > 0xFFFFFFFF for rows in expected_rows for _, _, address in rows)
        digest.update(json.dumps((gate, order, align, first_order, hot_base, actual)).encode())
    return dict(**totals, result_sha256=digest.hexdigest())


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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
