"""Replay Intel's native function enumeration and stable layout ordering."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
from random import Random

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_GS_BASE, UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX

from ibot.reference.function_splitting import order_profile_split_functions
from .audit_intel_cold_function_split import STACK
from .audit_intel_icp_index_vector import IndexVectorProbe
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_split_profile_callers import ENUMERATE
from .audit_intel_x86_shortening import map_ranges


ARENA = 0x5800000
CONTEXT, FIRST, OUTPUT, TLS = (ARENA + offset for offset in (0, 0x800, 0x1000, 0x1100))
COOKIE, ISA_FEATURES = 0x215BEC0, 0x215BE84
TEMP_ALLOCATE, TEMP_FREE, FILL = 0x3BA2E8, 0x3BA2FC, 0x172CE00
RANGES = {
    "enumerate_functions_by_layout_order": (ENUMERATE, 0x300151),
    "iterate_function_address_tree": (0x290D80, 0x290DE6),
    "insertion_sort_functions": (0x305970, 0x305A72),
    "stable_sort_functions": (0x305A80, 0x305B82),
    "stable_sort_functions_with_buffer": (0x305C50, 0x305F04),
    "merge_sorted_function_halves": (0x305F10, 0x306062),
    "merge_functions_to_buffer": (0x306260, 0x306380),
    "merge_functions_with_buffer": (0x306380, 0x306598),
    "merge_functions_by_rotation": (0x3067A0, 0x306962),
    "rotate_partial_function_runs": (0x306970, 0x306B33),
    "probe_thread_stack": (0x5509F0, 0x550A3E),
    "check_stack_cookie": (0x3BAB10, 0x3BAB2E),
    "reverse_pointer_run": (0x3B74B0, 0x3B7580),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x2FFF54], 1) == COOKIE
    assert rip_target(instructions[0x3B74BF], 0) == ISA_FEATURES
    for site, mnemonic, operands in (
        (0x2FFF66, "mov", "rdi, qword ptr [rcx + 0xb8]"), (0x2FFFD4, "mov", "rbx, qword ptr [rbp + 0xb0]"),
        (0x300010, "add", "rax, 0x28"), (0x30001C, "call", "0x290d80"),
        (0x300040, "cmp", "rdi, 0x20"), (0x300052, "call", "0x305970"), (0x30006D, "cmp", "rbx, 0x200"),
        (0x3000FA, "call", "0x305a80"), (0x3059B6, "mov", "ecx, dword ptr [rdi + 0x290]"),
        (0x3059D7, "setb", "dl"),
    ):
        row = instructions[site]
        assert (row.mnemonic, row.op_str) == (mnemonic, operands), (hex(site), row.mnemonic, row.op_str)
    return dict(ranges=ranges, synthetic_inputs=["original address tree and unsigned layout ordinals",
                "thread stack and scalar CPU features", "runtime allocation, fill and byte copy"])


class NativeFunctionEnumeration:
    def install_function_enumerator(self, image):
        map_ranges(self.machine, image, (*RANGES.values(), (FILL, FILL + 1), (TEMP_ALLOCATE, TEMP_FREE + 1)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, ((COOKIE, COOKIE + 8), (ISA_FEATURES, ISA_FEATURES + 1)),
                   UC_PROT_READ, reuse_pages=True)
        self.put(ISA_FEATURES, "B", 0)
        for address, callback in ((FILL, self.fill), (TEMP_ALLOCATE, self.allocate_buffer), (TEMP_FREE, self.release)):
            self.machine.mem_write(address, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def fill(self, uc, address, size, data):
        destination = uc.reg_read(UC_X86_REG_RCX)
        value = uc.reg_read(UC_X86_REG_RDX) & 0xFF
        count = uc.reg_read(UC_X86_REG_R8)
        assert value == 0 and count < self.max_allocation_size
        uc.mem_write(destination, bytes(count))
        uc.reg_write(UC_X86_REG_RAX, destination)

    def allocate_buffer(self, uc, address, size, data):
        requested = uc.reg_read(UC_X86_REG_RCX)
        self.requests.append(requested)
        uc.reg_write(UC_X86_REG_RAX, self.reserve(requested) if self.heap_buffer else 0)


class FunctionOrderProbe(NativeFunctionEnumeration, IndexVectorProbe):
    stack_pointer = STACK + 0x7808
    heap_base = 0x5810000
    heap_size = 0x200000
    max_allocation_size = 0x180000

    def __init__(self, image):
        super().__init__(image)
        self.install_function_enumerator(image)
        self.machine.mem_map(ARENA, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        self.machine.mem_map(STACK, 0x8000, UC_PROT_READ | UC_PROT_WRITE)
        self.put(TLS + 0x10, "Q", STACK)
        self.machine.reg_write(UC_X86_REG_GS_BASE, TLS)

    def enumerate(self, entries, heap_buffer):
        self.heap_cursor, self.allocations = self.heap_base, {}
        self.heap_buffer, self.requests = heap_buffer, []
        header = self.reserve((len(entries) + 1) * 0x300)
        nodes = put_address_tree(self, header, ((address, 0) for address, _ in entries), stride=0x300)
        for address, ordinal in entries:
            self.put(nodes[address] + 0x290, "I", ordinal)
        self.put(CONTEXT + 0xB0, "2Q", header, len(entries))
        self.put(OUTPUT, "3Q", FIRST, FIRST, FIRST)
        result = self.call(ENUMERATE, ((UC_X86_REG_RCX, CONTEXT), (UC_X86_REG_RDX, OUTPUT)), count=2_000_000)
        assert result == OUTPUT
        start, end, capacity = self.get(OUTPUT, "3Q")
        assert end == capacity and end - start == 8 * len(entries)
        if start:
            raw = self.get(start - 8, "Q")[0] if len(entries) >= 512 else start
            assert self.allocations.keys() == {header, raw}
            if len(entries) >= 512:
                assert start % 32 == 0 and 8 <= start - raw <= 39
        else:
            assert not entries and self.allocations.keys() == {header}
        addresses = {function: address for address, function in nodes.items()}
        return tuple(addresses[function] for function in self.get(start, f"{len(entries)}Q")) if entries else ()


def compare(image):
    probe = FunctionOrderProbe(image)
    counts = Counter(cases=0, functions_ordered=0, insertion_sorts=0, merge_sorts=0, heap_buffers=0,
                     stack_buffer_fallbacks=0, placements_without_ordinals=0, ordinal_ties=0)
    digest = hashlib.sha256()
    for size, distribution in product((0, 1, 6, 16, 31, 32, 33, 48, 65, 127, 257, 1024, 1025, 1103), range(3)):
        source = Random(size + distribution * 43)
        if distribution == 0:
            pool = (0, 1, 1, 64, 0x80000005, 0xFFFFFFFE, 0xFFFFFFFF)
            ordinals = tuple(source.choice(pool) for _ in range(size))
        elif distribution == 1:
            ordinals = tuple(range(size, 0, -1))
        else:
            ordinals = (0xFFFFFFFF,) * size
        entries = list(zip((0x600000000 + i * 0x80 for i in range(size)), ordinals, strict=True))
        source.shuffle(entries)
        expected = order_profile_split_functions(entries)
        for heap_buffer in (False, True) if size > 1024 else (True,):
            actual = probe.enumerate(entries, heap_buffer)
            assert actual == expected, (size, distribution, heap_buffer, actual[:20], expected[:20])
            assert bool(probe.requests) == (size > 1024)
            if probe.requests:
                assert probe.requests[0] == ((size + 1) // 2) * 8
            counts["cases"] += 1
            counts["functions_ordered"] += size
            counts["insertion_sorts"] += size <= 32
            counts["merge_sorts"] += size > 32
            counts["heap_buffers"] += size > 1024 and heap_buffer
            counts["stack_buffer_fallbacks"] += size > 1024 and not heap_buffer
            counts["placements_without_ordinals"] += ordinals.count(0xFFFFFFFF)
            counts["ordinal_ties"] += size - len(set(ordinals))
            digest.update(json.dumps((size, distribution, heap_buffer, probe.requests, actual)).encode())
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
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
