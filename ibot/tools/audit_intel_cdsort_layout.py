"""Replay the complete Intel CDSort solver and optionally compare LLVM 19."""

import argparse
from collections import Counter
import ctypes
import hashlib
from itertools import product
import json
import math
from pathlib import Path
from random import Random
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_XMM0, UC_X86_REG_XMM1

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_order import (
    CallSample, FunctionCluster, FunctionNode, ProfiledFunction, assign_function_indices, cdsort_inputs,
    function_emission_order,
)
from .audit_intel_cdsort_handoff import CDSORT_MODE, SOLVER, CDSortHandoffProbe, cases as handoff_cases
from .audit_intel_ext_tsp_graph import SUPPORT as GRAPH_SUPPORT
from .audit_intel_ext_tsp_layout import SUPPORT as MERGE_SUPPORT
from .audit_intel_function_emission_order import ORIGINAL_BASE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target
from .audit_intel_x86_shortening import map_ranges


ALGORITHM, READ_RESULT, MERGE, POWER = 0x86B1F0, 0x382B6D, 0x86F846, 0x170A9E0
ALIGNED_ALLOCATE, ALIGNED_FREE = 0x281280, 0x281290
DEFAULT_CONFIG = (16, 2048, 128, 0.25, 0.25)
OPTIONS = {
    "cache_entries": (0x222AB68, 0x222ABE0, "I"), "cache_size": (0x222A7D0, 0x222A848, "I"),
    "max_chain_size": (0x222A510, 0x222A588, "I"), "distance_power": (0x222B280, 0x222B2F8, "d"),
    "frequency_scale": (0x222A8B0, 0x222A928, "d"),
}
RANGES = {
    "build_config_and_call_cdsort": (SOLVER, 0x86B1EE),
    "initialize_run_finalize_and_destroy_cdsort": (ALGORITHM, 0x86B64F),
    "initialize_cdsort_graph": (0x86E870, 0x86F3A2),
    "merge_chains_by_cdsort_gain": (0x86F3B0, 0x86FBDB),
    "concatenate_cdsort_chains": (0x870070, 0x8706CB),
}
SUPPORT = ((0x86B650, 0x873B00), (0x8741E0, 0x87426A), *GRAPH_SUPPORT.values(), *MERGE_SUPPORT.values(), (0x1F6490, 0x1F65C5),
           (0x2AF150, 0x2AF1A5), (0x2F7460, 0x2F7520), (0x2800A0, 0x280164), (0x283AD0, 0x283D2B))
READ_ONLY = ((0x1753E00, 0x1754200), (0x1D9F1A0, 0x1D9F240), (0x1D16318, 0x1D16328))


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert struct.unpack("<2d", read_rva(image, rip_target(instructions[0x86B106], 1), 16)) == DEFAULT_CONFIG[3:]
    for site, value in zip((0x86B101, 0x86B10E, 0x86B11B), DEFAULT_CONFIG[:3], strict=True):
        assert instructions[site].operands[1].imm == value
    for site, (occurrence, _, _) in zip((0x86B0F9, 0x86B121, 0x86B13C, 0x86B150, 0x86B175), OPTIONS.values(), strict=True):
        assert rip_target(instructions[site], 0) == occurrence
    assert instructions[0x86B2BA].op_str == hex(RANGES["initialize_cdsort_graph"][0])
    assert instructions[0x86B2C4].op_str == hex(RANGES["merge_chains_by_cdsort_gain"][0])
    assert instructions[0x86B2D1].op_str == hex(RANGES["concatenate_cdsort_chains"][0])
    return dict(ranges=ranges, default_config=dict(zip(OPTIONS, DEFAULT_CONFIG, strict=True)), options=OPTIONS,
                support_sha256={hex(start): hashlib.sha256(read_rva(image, start, end - start)).hexdigest()
                                for start, end in (*SUPPORT, *READ_ONLY)},
                components=["cdsort-handoff.json", "function-emission-order.json"],
                synthetic_inputs=["call graphs, decoded functions and option occurrences", "runtime allocation and power function"])


class NativeCDSort:
    def install_native_cdsort(self, image, *, supply_aligned_allocator):
        services = [(POWER, self.power)]
        if supply_aligned_allocator:
            services.extend(((ALIGNED_ALLOCATE, self.allocate), (ALIGNED_FREE, self.release)))
        map_ranges(self.machine, image, (*RANGES.values(), *SUPPORT, *((site, site + 1) for site, _ in services)),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        map_ranges(self.machine, image, READ_ONLY, UC_PROT_READ, reuse_pages=True)
        for page in {address & -0x1000 for address, _, _ in OPTIONS.values()}:
            if not any(start <= page <= end for start, end, _ in self.machine.mem_regions()):
                self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        for site, handler in services:
            self.machine.mem_write(site, b"\xc3")
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)
        for site, handler in ((ALGORITHM, self.record_config), (MERGE, self.record_merge), (READ_RESULT, self.record_result)):
            self.machine.hook_add(UC_HOOK_CODE, handler, begin=site, end=site)

    def configure(self, overrides):
        self.merges, self.power_calls = 0, 0
        self.actual_config, self.actual_order, self.solver_input = None, None, None
        for name, (occurrence, value, fmt) in OPTIONS.items():
            self.put(occurrence, "H", name in overrides)
            self.put(value, fmt, overrides.get(name, 0))
        return tuple(overrides.get(name, default) for name, default in zip(OPTIONS, DEFAULT_CONFIG, strict=True))

    def solve(self, uc, address, size, data):
        self.record_inputs(uc)
        self.result_pointer = uc.reg_read(UC_X86_REG_RCX)

    def record_config(self, uc, address, size, data):
        assert self.actual_config is None
        self.actual_config = self.get(uc.reg_read(UC_X86_REG_RDX), "III4xdd")

    def record_merge(self, uc, address, size, data):
        self.merges += 1

    def record_result(self, uc, address, size, data):
        assert self.actual_order is None
        self.actual_order = self.ordinals(self.result_pointer)

    def power(self, uc, address, size, data):
        self.power_calls += 1
        base, exponent = (struct.unpack("<d", (uc.reg_read(reg) & UNKNOWN_COUNT).to_bytes(8, "little"))[0]
                          for reg in (UC_X86_REG_XMM0, UC_X86_REG_XMM1))
        uc.reg_write(UC_X86_REG_XMM0, int.from_bytes(struct.pack("<d", math.pow(base, exponent)), "little"))


class NativeCDSortProbe(NativeCDSort, CDSortHandoffProbe):
    instruction_limit = 14_000_000

    def __init__(self, image):
        super().__init__(image)
        self.install_native_cdsort(image, supply_aligned_allocator=True)


class LLVMConfig(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint if fmt == "I" else ctypes.c_double) for name, (_, _, fmt) in OPTIONS.items()]


class LLVMCDSort:
    def __init__(self, path):
        self.library = ctypes.CDLL(str(path.resolve()))
        column = ctypes.POINTER(ctypes.c_uint64)
        self.library.replay_cdsort.argtypes = (ctypes.POINTER(LLVMConfig), ctypes.c_size_t, column, column,
                                               ctypes.c_size_t, column, column, column)
        self.library.replay_cdsort.restype = ctypes.c_size_t

    def order(self, config, inputs):
        sizes, counts, calls, offsets = inputs
        nodes, edges = len(sizes), len(calls)
        word = ctypes.c_uint64
        order = (word * nodes)()
        call_words = (word * (3 * edges))(*(value for call in calls for value in call))
        returned = self.library.replay_cdsort(ctypes.byref(LLVMConfig(*config)), nodes, (word * nodes)(*sizes),
                                               (word * nodes)(*counts), edges, call_words, (word * edges)(*offsets), order)
        assert returned == nodes
        return tuple(order)


def cases():
    yield from handoff_cases()
    large_functions = (FunctionNode(6800, 10000), FunctionNode(10200, 80), FunctionNode(8700, 3300),
                       FunctionNode(2900, 4920), FunctionNode(35, 83), FunctionNode(3000, 0))
    yield large_functions, (CallSample(0, 2, 1000, 5200), CallSample(2, 0, 450, 7000), CallSample(2, 3, 850, 590),
                            CallSample(3, 1, 70, 289), CallSample(1, 4, 37, 5400), CallSample(3, 4, 211, 2315))
    yield ((FunctionNode(64, 300), FunctionNode(64, 300), FunctionNode(64, 300)),
           (CallSample(0, 1, 100, 64), CallSample(1, 2, 100, 64), CallSample(2, 0, 100, 64)))


def compare(image, oracle=None):
    probe = NativeCDSortProbe(image)
    rng = Random(0x86B1F0)
    totals, witnesses = Counter(), []
    digest = hashlib.sha256()
    overrides = {
        "default": {}, "explicit_defaults": dict(zip(OPTIONS, DEFAULT_CONFIG, strict=True)),
        "lower_cache_capacity": {"cache_entries": 2, "cache_size": 192, "frequency_scale": 1.0},
        "short_chains": {"max_chain_size": 2}, "distance_only": {"distance_power": 0.5, "frequency_scale": 0.0},
        "frequency_only": {"cache_size": 192, "distance_power": 0.0, "frequency_scale": 2.0},
        "zero_gain": {"distance_power": 0.0, "frequency_scale": 0.0},
    }
    for (nodes, calls), (name, options) in product(cases(), overrides.items()):
        graph = probe.build(nodes, calls)
        settings = probe.configure(options)
        count = len(nodes)
        keys = [ORIGINAL_BASE + 0x2000 + i * 0x80 for i in range(count + 4)]
        rng.shuffle(keys)
        rows = tuple(ProfiledFunction(addr, None, rng.choice((0, None, 92)), rng.choice((0.5, 1.0, 1.0))) for addr in keys)
        requested = 3 if name == "explicit_defaults" else CDSORT_MODE
        records, placed = probe.project_and_place(rows, tuple(keys[:count]), None, requested)
        inputs = cdsort_inputs(graph)
        order = probe.applied_order
        assert probe.actual_config == settings and probe.solver_input == inputs
        assert order == probe.actual_order and probe.merges <= max(0, count - 1)
        if name == "zero_gain":
            assert probe.merges == 0
        if oracle is not None:
            assert order == oracle.order(settings, inputs), (name, inputs, order)
        cluster = FunctionCluster(order, 0, 0, 0.0, False)
        assert placed == assign_function_indices(graph, (cluster,), tuple(keys[:count]), rows)
        emitted = probe.emit(records, (), True)
        assert emitted == function_emission_order(placed.indices, ())
        totals.update(graphs=1, functions=count, call_edges=len(inputs.calls), merges=probe.merges,
                      power_calls=probe.power_calls, writer_records=len(emitted.emitted), option_overrides=bool(options))
        digest.update(repr((settings, order, placed, emitted)).encode("ascii"))
        if nodes and nodes[0].size in (6800, 64):
            witnesses.append(dict(config=name, settings=settings, selected_order=order, merges=probe.merges))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--llvm-bridge", type=Path)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    oracle = LLVMCDSort(args.llvm_bridge) if args.llvm_bridge else None
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(image, oracle))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
