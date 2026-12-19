"""Replay Intel's function order into the native writer's record vectors."""

import argparse
import hashlib
from itertools import chain
import json
from pathlib import Path
import random

import pefile
from unicorn.x86_const import UC_X86_REG_RDI

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_order import FunctionEmissionOrder, ProfiledFunction, function_emission_order
from .audit_intel_hfsort_graph import cases as graph_cases
from .audit_intel_hfsort_layout import sort_cases
from .audit_intel_hfsort_placement import CONTEXT, HFSortPlacementProbe
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_pass_gates import OPTIONS_GLOBAL


BEGIN, TABLE_READY, RECORDS_READY = 0x14F706, 0x14FD9A, 0x15052C
ORIGINAL_BASE = 0x140000000
REORDER_SLOT = 0x170
DATA = 0x5800000
CONTROLLER, WRITER, OPTIONS, OPTION_RECORDS = (DATA + offset for offset in (0, 0x440, 0x600, 0xA00))
RANGES = {
    "function_reorder_option_initializer": (0x6545C, 0x654D1),
    "build_order_tree_from_functions": (BEGIN, TABLE_READY),
    "append_emission_records_from_order_tree": (TABLE_READY, RECORDS_READY),
    "insert_order_tree_key": (0x141110, 0x141441),
    "original_relative_function_address": (0x11F020, 0x11F0D6),
    "append_original_function_metadata": (0xDA3A0, 0xDA721),
    "insert_metadata_tree_key": (0xDA8E0, 0xDAC07),
}
DUPLICATE_DIAGNOSTIC = 0x14F84A
COUNT_DIAGNOSTICS = (0x14FB3F, 0x14FD14)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    assert image.get_string_at_rva(rip_target(instructions[0x65490], 1)) == b"Settings::FunctionReorder"
    assert instructions[0x65478].operands[1].imm == 1
    assert rip_target(instructions[0x14F764], 1) == OPTIONS_GLOBAL
    for address, mnemonic, operands in (
        (0x14F76B, "mov", "rax, qword ptr [rax + 0x170]"), (0x14F772, "cmp", "dword ptr [rax + 0x30], 0"),
        (0x14F7D3, "mov", "eax, dword ptr [rbx + 0x2b8]"), (0x14F91D, "call", "0x141110"),
        (0x14F926, "mov", "qword ptr [rax], rcx"), (0x14FA53, "inc", "r12"),
        (0x14FB1B, "cmp", "rax, qword ptr [r15 + 0xb8]"), (0x14FC13, "call", "0x141110"),
        (0x14FDE4, "cmp", "byte ptr [r13 + 0xf9], 0"), (0x14FE7B, "mov", "qword ptr [rsi], rdx"),
        (0x150448, "call", "0x11f020"), (0x150455, "call", "0xda3a0"),
    ):
        inst = instructions[address]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(address)
    return dict(ranges=ranges, default_reorder=True, synthetic_inputs=["function map and secondary writer settings",
                                                                     "preallocated writer vectors and diagnostics",
                                                                     "runtime allocation and memory copying"])


class FunctionEmissionOrderProbe(HFSortPlacementProbe):
    code_ranges = {**HFSortPlacementProbe.code_ranges, **RANGES}

    def __init__(self, image):
        super().__init__(image)
        self.machine.mem_map(DATA, 0x1000)
        self.machine.mem_map(OPTIONS_GLOBAL & -0x1000, 0x1000)
        self.put(OPTIONS_GLOBAL, "Q", OPTIONS)
        for slot, index in ((0x168, 0), (REORDER_SLOT, 1), (0x1C0, 2), (0x340, 3)):
            self.put(OPTIONS + slot, "Q", OPTION_RECORDS + 0x40 * index)
        self.put(OPTION_RECORDS + 0xF0, "B", 1)

    def emit(self, records, excluded, reorder):
        self.diagnostics = []
        self.put(OPTION_RECORDS + 0x70, "I", reorder)
        self.put(CONTROLLER + 0x220, "Q", CONTEXT)
        self.put(CONTROLLER + 0x20, "Q", WRITER)
        self.put(CONTROLLER + 0x90, "Q", ORIGINAL_BASE)
        self.put(CONTROLLER + 0x68, "Q", 0)
        addresses = {pointer: address for address, pointer in records.items()}
        for record, address in addresses.items():
            self.put(record + 0x29, "B", 0)
            self.put(record + 0xF9, "B", address in excluded)
        count = len(records)
        record_start = self.reserve(0x58 * count) if count else 0
        metadata_start = self.reserve(0x68 * count) if count else 0
        self.put(CONTROLLER + 0x28, "3Q", record_start, record_start, record_start + 0x58 * count)
        metadata_head = self.reserve(0x30)
        self.put(metadata_head, "3QH", metadata_head, metadata_head, metadata_head, 0x101)
        self.put(WRITER + 0x50, "5Q", metadata_head, 0, metadata_start, metadata_start, metadata_start + 0x68 * count)
        self.put(FRAME + 0x3E0, "Q", CONTROLLER)
        self.run_span(BEGIN, RECORDS_READY, ((UC_X86_REG_RDI, CONTROLLER),), instruction_limit=900_000)
        head, tree_size = self.get(FRAME + 0x230, "2Q")
        ordered = tuple(sorted((key, addresses[pointer]) for key, pointer in self.read_tree(head).items()))
        assert tree_size == len(ordered)
        emitted = tuple(addresses[self.get(row, "Q")[0]] for row in self.rows(CONTROLLER + 0x28, 0x58))
        assert self.get(CONTROLLER + 0x68, "Q") == (len(emitted),)
        metadata = tuple(self.get(row + 8, "I")[0] for row in self.rows(WRITER + 0x60, 0x68))
        assert metadata == tuple(address - ORIGINAL_BASE for address in emitted)
        assert self.get(WRITER + 0x58, "Q") == (len(metadata),)
        assert set(self.diagnostics) <= {DUPLICATE_DIAGNOSTIC, *COUNT_DIAGNOSTICS}
        missing = count - tree_size
        assert sum(diag in COUNT_DIAGNOSTICS for diag in self.diagnostics) == bool(missing)
        return FunctionEmissionOrder(ordered, emitted, self.diagnostics.count(DUPLICATE_DIAGNOSTIC), missing)


def compare(image):
    probe = FunctionEmissionOrderProbe(image)
    rng = random.Random(0x14F706)
    totals = dict(placement_handoffs=0, runs=0, source_functions=0, order_entries=0, emitted_functions=0,
                  duplicate_index_reports=0, count_mismatch_reports=0)

    def check(records, indices, mode):
        excluded = {address for address in indices if rng.randrange(5) == 0}
        actual = probe.emit(records, excluded, mode)
        assert actual == function_emission_order(indices, excluded, reorder=bool(mode)), (indices, actual)
        totals["runs"] += 1
        totals["source_functions"] += len(indices)
        totals["order_entries"] += len(actual.entries)
        totals["emitted_functions"] += len(actual.emitted)
        totals["duplicate_index_reports"] += actual.duplicate_indices
        totals["count_mismatch_reports"] += bool(actual.missing_entries)

    for nodes, calls in chain(graph_cases(), sort_cases()):
        probe.build(nodes, calls)
        probe.cluster()
        addresses = [ORIGINAL_BASE + 0x4000 + index * 0x230 for index in range(len(nodes) + 4)]
        rng.shuffle(addresses)
        rows = tuple(ProfiledFunction(address, None, rng.choice((0, 9, UNKNOWN_COUNT)), rng.choice((0.5, 1.0, 1.0)))
                     for address in addresses)
        placed = probe.place(tuple(addresses[:len(nodes)]), rows)
        check(probe.function_records, placed.indices, 1)
        check(probe.function_records, placed.indices, 0)
        totals["placement_handoffs"] += 1

    for indices in ((), (None,), (9, None, 2, None, 0), (0, 0, None, 42, 42, None), (3, 0, 1, None),
                    (0xFFFFFFFE, 0x80000000, None, 42)):
        rows = tuple(ProfiledFunction(ORIGINAL_BASE + 0x100 * (index + 1), value, None, 0.0)
                     for index, value in enumerate(indices))
        for mode in (0, 1, 0x100):
            probe.cursor, probe.allocations = HEAP, {}
            records = probe.seed_functions(rows)
            check(records, {row.address: row.index for row in rows}, mode)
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
