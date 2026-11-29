"""Replay saved calls from stale profiles into Intel's default function layout."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_RBX, UC_X86_REG_RDX, UC_X86_REG_RSP, UC_X86_REG_XMM3

from ibot.reference.control_flow import UNKNOWN_COUNT
from ibot.reference.function_order import CallSample, ProfiledFunction, use_saved_function_calls
from .audit_intel_function_emission_order import FunctionEmissionOrderProbe
from .audit_intel_function_order_hot_size import FunctionOrderHotSizeProbe
from .audit_intel_function_order_pipeline import ADDRESSES, expected_graph, verify_placement
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_x86_shortening import map_ranges


BEGIN_FALLBACK, TRANSFER = 0x81D3E7, 0x81E189
RANGES = {
    "select_saved_calls_when_profile_quality_is_stale": (0x81D3A1, 0x81D46B),
    "resolve_saved_symbol_and_transfer_weighted_arc": (0x81E080, 0x81E1B8),
}
RECORDS = (
    (1, 2, 11, 3), (2, 0x100, 8, 2), (1, 0xFFFFFFFFFFFFFFFF, UNKNOWN_COUNT, 14),
    (0, 27, 33, 1), (3, 13, 57, 2), (None, 15, 56, 30), (2, 2, 0, 7),
)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for site, mnemonic, operands in (
        (0x81D3BF, "ucomiss", "xmm0, xmm6"), (0x81D3DA, "cmp", "dword ptr [rbx + 0x1d0], 0"),
        (0x81D437, "mov", "qword ptr [rsp + 0x48], r14"), (0x81D447, "call", "0x81e080"),
        (0x81E0A4, "call", "0x2ffc00"), (0x81E0CC, "jne", "0x81e1a0"), (TRANSFER, "call", "0x8646e0"),
    ):
        assert (instructions[site].mnemonic, instructions[site].op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, components=["function-order-pipeline.json", "function-order-hot-size.json", "hfsort-layout.json"],
                synthetic_inputs=["decoded blocks and attached saved call records", "symbol map and function profile quality",
                                  "runtime allocation and copying", "writer context rebuilt from the output index handoff"])


class StaleCallOrderProbe(FunctionOrderHotSizeProbe):
    def __init__(self, image):
        super().__init__(image)
        map_ranges(self.machine, image, (RANGES["resolve_saved_symbol_and_transfer_weighted_arc"],),
                   UC_PROT_READ | UC_PROT_EXEC, reuse_pages=True)
        for site, callback in ((BEGIN_FALLBACK, self.record_fallback), (TRANSFER, self.record_transfer)):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=site, end=site)

    def seed_saved_calls(self, symbols, records):
        self.fallbacks, self.transfers = [], []
        table = self.reserve(32 * len(records)) if records else 0
        for i, (target, offset, count, misses) in enumerate(records):
            self.put(table + 32 * i, "4Q", symbols[target] if target is not None else 0, offset, count, misses)
        self.put(self.functions[0] + 0x1C8, "Q2I", table, len(records), len(records))

    def record_fallback(self, uc, address, size, data):
        self.fallbacks.append(self.functions.index(uc.reg_read(UC_X86_REG_RBX)))

    def record_transfer(self, uc, address, size, data):
        source, target = (uc.reg_read(reg) for reg in (UC_X86_REG_RDX, UC_X86_REG_R8))
        offset, = self.get(uc.reg_read(UC_X86_REG_RSP) + 0x20, "d")
        weight, = struct.unpack("<d", (uc.reg_read(UC_X86_REG_XMM3) & UNKNOWN_COUNT).to_bytes(8, "little"))
        self.transfers.append(CallSample(source, target, weight, offset))


def compare(image):
    probe, writer = StaleCallOrderProbe(image), FunctionEmissionOrderProbe(image)
    totals, examples, digest = Counter(), [], hashlib.sha256()
    layout, counts = (0, 1, 2), (UNKNOWN_COUNT, 0, 12)
    for quality, source_count, present, enabled, weighted, omit_self, target_state, hot in product(
        (1.0, 0.5, float("nan")), (30, 0, None), (False, True), (False, True),
        (False, True), (False, True), (1, 2), (False, True),
    ):
        rows = tuple(ProfiledFunction(address, None, count, q) for address, count, q in
                     zip(ADDRESSES, (source_count, 15, 7), (quality, 1.0, 1.0), strict=True))
        states = (2, target_state, 2)
        records = RECORDS if present else ()
        symbols = probe.prepare_order(layout, counts, rows, states, True)
        probe.seed_fragments((21, 6), True)
        probe.seed_saved_calls(symbols, records)
        clusters, placement = probe.order_prepared(rows, (enabled, hot, False, weighted, omit_self))
        order, graph = expected_graph(layout, counts, rows, states, True, weighted, omit_self,
                                      has_multiple_fragments=True, use_hot_size=hot, use_perf_data=enabled, saved_calls=records)
        emitted = verify_placement(probe, writer, order, graph, rows, clusters, placement)
        fallback = source_count is not None and use_saved_function_calls(quality, present, enabled)
        assert probe.fallbacks == ([0] if fallback else [])
        expected_transfers, clamped = [], 0
        if fallback:
            source_size = graph.nodes[order.index(0)].size
            for target, offset, count, _ in records:
                if target not in order or (target == 0 and omit_self):
                    continue
                weight = count if weighted and count != UNKNOWN_COUNT else 1
                expected_transfers.append(CallSample(order.index(0), order.index(target), float(weight), float(min(source_size, offset))))
                clamped += offset > source_size
        assert probe.transfers == expected_transfers
        totals.update(graphs=1, fallbacks=fallback, raw_records=len(records) if fallback else 0,
                      restored_call_samples=len(expected_transfers), clamped_call_offsets=clamped,
                      writer_records=len(emitted.emitted))
        digest.update(repr((order, graph, expected_transfers, clusters, placement, emitted)).encode("ascii"))
        if fallback and quality == 0.5 and source_count == 30 and weighted and omit_self and target_state == 2:
            examples.append(dict(use_hot_size=hot, graph_nodes=graph.nodes, saved_calls=expected_transfers, arc_offsets=graph.arcs))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), examples=examples)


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
    args.out.write_text(json.dumps(dict(sha256=digest, **observe(args.dll, image), comparison=compare(image)), indent=2) + "\n")


if __name__ == "__main__":
    main()
