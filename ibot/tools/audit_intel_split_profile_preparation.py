"""Replay Intel's full preparation for cache-directed function splitting."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from typing import NamedTuple

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_splitting import (
    index_profile_split_calls, order_profile_split_functions, profile_split_block_cache, profile_split_layout_eligible,
)
from .audit_intel_false_dep_callee_admission import LOCK as LOCK_SYMBOLS, UNLOCK as UNLOCK_SYMBOLS
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_split_branch_sizing import EMIT_CONTEXT, BranchSplitProbe
from .audit_intel_split_fragment_emission import ALIGN_BLOCKS
from .audit_intel_split_function_order import NativeFunctionEnumeration
from .audit_intel_split_pipeline import CONTEXT, expected_measurement
from .audit_intel_split_profile_baseline import BASELINE, CACHE_OFFSETS, RANGES as BASELINE_RANGES, read_profile_split_cache
from .audit_intel_split_profile_call_graph import (
    BUILD_CALL_INDEX, METHODS, RANGES as CALL_RANGES, read_profile_call_index, write_profile_call_symbols,
)
from .audit_intel_split_profile_measurement import STRATEGY
from .audit_intel_x86_shortening import map_ranges


ALLOCATE_ALIGNED = 0x281280
RANGES = {
    **BASELINE_RANGES, **CALL_RANGES,
    "allocate_and_rehash_block_caches": (0x27B2B0, 0x27B3FD),
    "lookup_block_cache_entry": (0x27F030, 0x27F120),
}


class BlockCode(NamedTuple):
    count: int
    fragment: int
    targets: tuple[int, ...]
    padding: int
    alignment: int


class DecodedFunction(NamedTuple):
    address: int
    ordinal: int
    samples: int
    quality: float
    blocks: tuple[BlockCode, ...]


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x37C28C, "call", "0x27b2b0"), (0x27B2F8, "mov", "ecx, 0x40"), (0x27B31A, "call", "0x281280"),
        (0x27B3B3, "call", "0x27f030"), (0x27B3E0, "call", "0x281290"), (0x37CC3D, "call", "0x2ffc00"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, native_receipts=["split-function-order.json", "split-branch-sizing.json", "split-profile-baseline.json",
                                                "split-profile-call-graph.json"],
                synthetic_inputs=["decoded x86 functions, original address tree and symbol table", "profile fields and initial layout",
                                  "assembler context, section factories and relocation sink", "runtime services"])


class ProfilePreparationProbe(NativeFunctionEnumeration, BranchSplitProbe):
    heap_size = 0x100000
    max_allocation_size = 0x20000

    def __init__(self, image):
        super().__init__(image)
        self.install_function_enumerator(image)
        services = {ALLOCATE_ALIGNED: self.allocate, LOCK_SYMBOLS: self.lock_symbols, UNLOCK_SYMBOLS: self.unlock_symbols}
        map_ranges(self.machine, image, (*RANGES.values(), *((site, site + 1) for site in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        self.machine.mem_map(STRATEGY, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for table, slot, method in METHODS:
            self.put(table + slot, "Q", method)
        for site, callback in services.items():
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def lock_symbols(self, uc, address, size, data):
        assert not self.symbols_locked and uc.reg_read(UC_X86_REG_RCX) == CONTEXT + 0x328
        self.symbols_locked = True

    def unlock_symbols(self, uc, address, size, data):
        assert self.symbols_locked and uc.reg_read(UC_X86_REG_RCX) == CONTEXT + 0x328
        self.symbols_locked = False

    def measure(self, uc, address, size, data):
        assert uc.reg_read(UC_X86_REG_RCX) == CONTEXT and uc.reg_read(UC_X86_REG_R9) & 0xFF == 1
        self.measuring_function = uc.reg_read(UC_X86_REG_R8)
        self.pending_result = uc.reg_read(UC_X86_REG_RDX)
        self.relocations = []

    def record_measurement(self, uc, address, size, data):
        self.emitted.append((self.addresses[self.measuring_function], self.read_measurement(self.measuring_function)))

    def prepare_function_table(self, functions):
        header = self.reserve((len(functions) + 1) * 0x550)
        table = put_address_tree(self, header, ((fn.address, 0) for fn in functions), stride=0x550)
        self.put(CONTEXT + 0xB0, "2Q", header, len(functions))
        pointers = tuple(table[fn.address] for fn in functions)
        self.addresses = {pointer: fn.address for pointer, fn in zip(pointers, functions, strict=True)}
        symbols = write_profile_call_symbols(self, CONTEXT, pointers, (*range(len(pointers)), None))
        expressions = tuple(self.reserve(0x18) for _ in symbols)
        for expression, symbol in zip(expressions, symbols, strict=True):
            self.put(expression, "B3xIQQ", 2, 0, 0, symbol)
        indices = {}
        for pointer, fn in zip(pointers, functions, strict=True):
            self.put(pointer + 0x290, "I", fn.ordinal)
            self.put(pointer + 0xA0, "Q", CONTEXT)
            counts = tuple(row.count for row in fn.blocks)
            fragments = tuple(row.fragment for row in fn.blocks)
            blocks = self.prepare_function(counts, (True,) * len(counts), fragments, fn.samples, fn.quality, function=pointer)
            indices.update({block: (fn.address, i) for i, block in enumerate(blocks)})
            decoded = []
            for row in fn.blocks:
                calls = tuple(("CALL64pcrel32", ((SYMBOL, expressions[target]),)) for target in row.targets)
                decoded.append((row.alignment, 0, 0, calls + (("NOOP", ()),) * row.padding + (("RET64", ()),)))
            self.prepare_decoded_blocks(pointer, decoded)
        return indices

    def prepare(self, functions, align):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.heap_buffer, self.requests = True, []
        self.locked, self.symbols_locked, self.emitted = False, False, []
        self.machine.mem_write(STRATEGY, bytes(0x98))
        self.put(STRATEGY + 8, "Q", CONTEXT)
        self.put(ALIGN_BLOCKS, "B", align)
        expressions = self.reserve(0x10000)
        self.put(EMIT_CONTEXT + 0xE8, "2Q", expressions, expressions + 0x10000)
        indices = self.prepare_function_table(functions)
        args = ((UC_X86_REG_RCX, STRATEGY),)
        self.call(BASELINE, args, count=2_000_000)
        caches = tuple(read_profile_split_cache(self, STRATEGY + offset) for offset in CACHE_OFFSETS)
        self.call(BUILD_CALL_INDEX, args, count=2_000_000)
        assert not self.locked and not self.symbols_locked and not self.requests
        assert caches == tuple(read_profile_split_cache(self, STRATEGY + offset) for offset in CACHE_OFFSETS)
        count, base = self.get(STRATEGY + 0x10, "2Q")
        capacities = tuple(capacity for _, capacity in caches)
        values = tuple({indices[pointer]: value for pointer, value in cache.items()} for cache, _ in caches)
        links = tuple(read_profile_call_index(self, STRATEGY + offset, indices, count) for offset in (0x68, 0x80))
        return values, capacities, (count, base), links


def fixture(size, reverse, invalid):
    functions = []
    for i in range(size):
        address = 0x100000000 + 0x100 * (size - i if reverse else i)
        ordinal = 0xFFFFFFFF if invalid and i % 11 == 3 else (size - i) // 3
        samples = UNKNOWN_COUNT if invalid and i % 13 == 4 else 80 if i % 4 else 0
        quality = 0.6 if invalid and i % 7 == 2 else 1.0
        next_fn = (i + 1) % size
        block_count = 0 if invalid and i % 5 == 1 else 3 + (i & 1)
        blocks = tuple(BlockCode(0 if block == 1 else UNKNOWN_COUNT if (i + block) % 7 == 6 else 60 + i,
                                 int(block == block_count - 1 and i % 3 != 2),
                                 (next_fn, i, next_fn) if block == 0 else (size, (i + block) % size),
                                 (i * 3 + block) % 11, 1 if not block else 1 << ((block + i) % 4))
                       for block in range(block_count))
        functions.append(DecodedFunction(address, ordinal, samples, quality, blocks))
    return tuple(functions)


def compare(image):
    probe = ProfilePreparationProbe(image)
    totals = Counter(cases=0, measured_functions=0, rejected_functions=0, cached_blocks=0, indexed_calls=0,
                     duplicate_edges=0, caches_rehashed=0, warm_base_bytes=0)
    digest = hashlib.sha256()
    for size, reverse, invalid, align in product((0, 1, 5, 16, 34, 48), (False, True), (False, True), (False, True)):
        functions = fixture(size, reverse, invalid)
        observed, capacities, counters, links = probe.prepare(functions, align)
        ordered = order_profile_split_functions(tuple((fn.address, fn.ordinal) for fn in functions))
        by_address = {fn.address: fn for fn in functions}
        eligible = tuple(by_address[address] for address in ordered if profile_split_layout_eligible(
            by_address[address].ordinal, by_address[address].samples, by_address[address].quality, len(by_address[address].blocks)))
        order, base = 0, 0
        records, measures, calls = {}, [], []
        for fn in eligible:
            fragments = tuple(block.fragment for block in fn.blocks)
            rows = tuple((5 * len(block.targets) + block.padding + 1, block.alignment, 0, 0) for block in fn.blocks)
            measurement = expected_measurement(fragments, rows, align)
            measures.append((fn.address, measurement))
            widths = tuple((fragment, start, end) for fragment, (start, end) in zip(fragments, measurement[2], strict=True))
            layout, order, base = profile_split_block_cache(widths, first_order=order, hot_base=base)
            records.update({(fn.address, i): row for i, row in enumerate(layout)})
            for i, block in enumerate(fn.blocks):
                targets = tuple((functions[target].address, 0) for target in block.targets if target < size)
                calls.append(((fn.address, i), block.count, targets))
        expected = tuple({block: values[i] for block, values in records.items()} for i in range(3))
        capacity = 64 if order else 0
        while capacity and order >= capacity * 3 // 4:
            capacity *= 2
        assert probe.emitted == measures and observed == expected and counters == (order, base)
        assert capacities == (capacity,) * 3
        assert links == index_profile_split_calls(expected[0], order, calls), (size, reverse, invalid, align, links)
        totals.update(cases=1, measured_functions=len(eligible), rejected_functions=size - len(eligible), cached_blocks=order,
                      indexed_calls=sum(map(len, links[0])), duplicate_edges=sum(len(row) - len(set(row)) for row in links[1]),
                      caches_rehashed=3 if capacity > 64 else 0, warm_base_bytes=base)
        digest.update(json.dumps((size, reverse, invalid, align, measures, sorted(records.items()), capacities, counters, links)).encode())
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
