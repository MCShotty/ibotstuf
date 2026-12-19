"""Replay Intel's native HFSort order through function index assignment."""

import argparse
import hashlib
from itertools import chain
import json
import math
from pathlib import Path
import random

import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R14, UC_X86_REG_RBP, UC_X86_REG_RBX, UC_X86_REG_RSI

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_order import FunctionPlacement, ProfiledFunction, assign_function_indices, hfsort_layout
from .audit_intel_hfsort_graph import CALL_GRAPH, cases as graph_cases
from .audit_intel_hfsort_layout import RESULT, HFSortLayoutProbe, sort_cases
from .audit_intel_icp_method_pairing import put_address_tree
from .audit_intel_icp_profile_attachment import SP
from .audit_intel_layout_modes import DEFAULT_FUNCTION_MODE, FUNCTION_MODE, QUALITY_ONE
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target


APPLY, APPLIED = 0x383D1D, 0x383D3B
ASSIGN, ASSIGNED, STATS, STATS_RETURN = 0x3813D0, 0x381589, 0x381620, 0x382429
VERBOSITY = 0x2218340
RANGES = {
    "apply_function_order_and_finalize": (APPLY, APPLIED),
    "write_function_indices": (ASSIGN, 0x381601),
    "skip_disabled_statistics": (STATS, 0x38166E),
}
DATA = 0x5770000
PASS, CONTEXT, FUNCTION_POINTERS, FUNCTION_TREE = (DATA + offset for offset in (0, 0x200, 0x800, 0x1000))
FUNCTION_DATA_SIZE, MAX_FIXTURES = 0x480, 160
INVALID_INDEX = 0xFFFFFFFF
FRAME = SP + 0x100


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert rip_target(instructions[0x3814F0], 1) == QUALITY_ONE
    assert rip_target(instructions[ASSIGNED], 0) == FUNCTION_MODE
    assert rip_target(instructions[0x381644], 1) == VERBOSITY
    for address, mnemonic, operands in (
        (0x383D2E, "call", "0x3813d0"), (0x383D33, "mov", "byte ptr [r14 + 0x424], 1"),
        (0x3814A8, "mov", "dword ptr [rcx + 0x290], edx"), (0x3814AE, "mov", "qword ptr [rsi + r8*8], rbx"),
        (0x381500, "cmp", "dword ptr [rax + 0x2b8], -1"), (0x381509, "cmp", "qword ptr [rax + 0x1d0], -1"),
        (0x38151B, "ucomiss", "xmm0, xmm1"), (0x38151E, "jp", "0x38152e"),
        (0x381528, "mov", "dword ptr [rax + 0x2b8], ecx"), (0x381668, "je", "0x382429"),
    ):
        inst = instructions[address]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(address)
    return dict(ranges=ranges, synthetic_inputs=["function address tree, profile flags, and existing indices",
                                                "call graph node mapping and default logging state",
                                                "runtime allocation and copying"])


class HFSortPlacementProbe(HFSortLayoutProbe):
    code_ranges = {**HFSortLayoutProbe.code_ranges, **RANGES, "return_from_disabled_stats": (STATS_RETURN, 0x382442)}

    def __init__(self, image):
        super().__init__(image)
        storage = 0x1000 + (MAX_FIXTURES + 1) * FUNCTION_DATA_SIZE
        self.machine.mem_map(DATA, (storage + 0xFFF) & -0x1000)
        for address in (FUNCTION_MODE, VERBOSITY):
            self.machine.mem_map(address & -0x1000, 0x1000)
        self.put(FUNCTION_MODE, "B", DEFAULT_FUNCTION_MODE)
        self.put(VERBOSITY, "I", 0)
        self.machine.hook_add(UC_HOOK_CODE, self.record_layout, begin=ASSIGNED, end=ASSIGNED)

    def record_layout(self, uc, address, size, data):
        assert self.observed is None
        vector = uc.reg_read(UC_X86_REG_RSI)
        count = self.node_count
        offsets = self.get(vector, f"{count}Q") if count else ()
        self.observed = offsets, uc.reg_read(UC_X86_REG_RBX), uc.reg_read(UC_X86_REG_R11)

    def seed_functions(self, functions):
        assert len(functions) <= MAX_FIXTURES
        addresses = put_address_tree(self, FUNCTION_TREE, ((rec.address, 0) for rec in functions), stride=FUNCTION_DATA_SIZE)
        for function in functions:
            record = addresses[function.address]
            self.put(record + 0x60, "Q", function.address)
            self.put(record + 0x1A8, "Qf", UNKNOWN_COUNT if function.count is None else function.count,
                     function.profile_quality)
            self.put(record + 0x290, "I", INVALID_INDEX if function.index is None else function.index)
        self.put(CONTEXT + 0xB0, "2Q", FUNCTION_TREE, len(functions))
        return addresses

    def place(self, node_addresses, functions):
        self.node_count = len(node_addresses)
        self.observed = None
        self.function_records = addresses = self.seed_functions(functions)
        self.put(CONTEXT + 0x424, "B", 0)
        self.put(PASS + 0x10, "3Q", *self.get(CALL_GRAPH, "3Q"))
        self.put(PASS + 0xA8, "Q", FUNCTION_POINTERS)
        if node_addresses:
            self.put(FUNCTION_POINTERS, f"{len(node_addresses)}Q", *(addresses[address] for address in node_addresses))
        self.put(FRAME - 0x68, "3Q", *self.get(RESULT, "3Q"))
        previous = set(self.allocations)
        self.run_span(APPLY, APPLIED, ((UC_X86_REG_R12, PASS), (UC_X86_REG_R14, CONTEXT), (UC_X86_REG_RBP, FRAME)))
        assert set(self.allocations) == previous and self.get(CONTEXT + 0x424, "B") == (1,)
        assert self.observed is not None
        indices = {address: self.get(record + 0x290, "I")[0] for address, record in addresses.items()}
        return FunctionPlacement({address: None if index == INVALID_INDEX else index for address, index in indices.items()},
                                 *self.observed)


def compare(image):
    probe = HFSortPlacementProbe(image)
    rng = random.Random(0x3813D0)
    totals = dict(graphs=0, function_records=0, clustered_indices=0, appended_profiled_indices=0,
                  existing_indices_preserved=0, missing_profile_count=0, inexact_profile_quality=0,
                  unordered_profile_quality=0, finalized_function_orders=0)
    for nodes, calls in chain(graph_cases(), sort_cases()):
        graph = probe.build(nodes, calls)
        layout = probe.cluster()
        expected_layout = hfsort_layout(graph)
        assert layout == expected_layout
        count = len(nodes)
        keys = [0x140005000 + node * 0x230 for node in range(count + 7)]
        rng.shuffle(keys)
        node_addresses = tuple(keys[:count])
        rows = tuple(
            ProfiledFunction(address, rng.choice((None, None, None, 0, 19, 142)),
                             rng.choice((None, UNKNOWN_COUNT, 0, 12, 123)),
                             rng.choice((1.0, 1.0, 1.0, 0.9, 1.25, float("nan"))))
            for address in keys
        )
        indices = probe.place(node_addresses, rows)
        expected = assign_function_indices(graph, expected_layout.clusters, node_addresses, rows)
        assert indices == expected, (nodes, indices, expected)
        clustered = {node_addresses[node] for cluster in layout.clusters for node in cluster.functions}
        totals["graphs"] += 1
        totals["function_records"] += len(rows)
        totals["clustered_indices"] += len(clustered)
        totals["appended_profiled_indices"] += indices.next_index - len(clustered)
        totals["finalized_function_orders"] += 1
        for address, initial, count, quality in rows:
            if address in clustered:
                continue
            value = indices.indices[address]
            totals["existing_indices_preserved"] += initial is not None and value == initial
            if initial is not None or value is not None:
                continue
            totals["missing_profile_count"] += count in (None, UNKNOWN_COUNT)
            if count not in (None, UNKNOWN_COUNT):
                totals["inexact_profile_quality"] += math.isfinite(quality) and quality != 1.0
                totals["unordered_profile_quality"] += math.isnan(quality)
    return totals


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
