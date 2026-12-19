"""Replay Intel's PE unwind-chain aggregation before source decoding."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile

from .audit_intel_native_decoded_module import compare as compare_decoded_module
from .audit_intel_optimized_static_execution import BASES
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges
from .audit_intel_pe_function_discovery import XDATA_RVA, FunctionDiscoveryProbe, exception_image
from .audit_intel_profiled_module_execution import TEXT_RVA


RANGES = {
    "check_and_append_a_chained_runtime_function": (0xF00F1, 0xF015B),
    "finish_chained_runtime_function_aggregation": (0xF0306, 0xF0332),
    "index_aggregate_extent_and_tally_rows": (0x1815DA, 0x18162D),
}


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(path, image, RANGES)
    for address, operands in (
        (0xF010C, "al, 0x38"), (0xF010E, "al, 0x20"), (0xF011E, "0xf1c90"),
        (0xF0127, "qword ptr [rax], rsi"), (0xF030A, "0xf1c90"),
        (0xF0321, "rax, qword ptr [rax - 0x50]"), (0xF0325, "qword ptr [rcx + 8], rax"),
        (0x18160B, "rax, 0xc"), (0x18162A, "qword ptr [rax], rdi"),
    ):
        assert instructions[address].op_str == operands, hex(address)
    return ranges


def chain_record(parent):
    return struct.pack("<4B3I", 0x21, 0, 0, 0, *parent)


def controls(probe):
    primary = (0x1000, 0x1008, XDATA_RVA)
    other = (0x1020, 0x1028, XDATA_RVA)
    child = (0x1008, 0x100D, XDATA_RVA + 0x10)
    grandchild = (0x100D, 0x1014, XDATA_RVA + 0x20)
    zero = (0, 0, 0)
    gap = (child[0] + 2, *child[1:])
    second_gap = (grandchild[0] + 1, *grandchild[1:])
    cases = (
        ("one_fragment", (primary, child, other), ((0x1000, 0x100D), other[:2]), 3),
        ("ends_at_table_limit", (primary, child), ((0x1000, 0x100D),), 2),
        ("two_fragments", (primary, child, grandchild, other), ((0x1000, 0x1014), other[:2]), 4),
        ("empty_rows_between_fragments", (primary, zero, child, zero, grandchild, other), ((0x1000, 0x1014), other[:2]), 4),
        ("adjacent_ordinary_functions", (primary, (*child[:2], XDATA_RVA), other), (primary[:2], child[:2], other[:2]), 3),
        ("noncontiguous_child", (primary, gap, other), (primary[:2], other[:2]), 2),
        ("noncontiguous_child_then_grandchild", (primary, gap, grandchild, other), (primary[:2], grandchild[:2], other[:2]), 3),
        ("noncontiguous_grandchild", (primary, child, second_gap, other), ((0x1000, 0x100D), other[:2]), 3),
        ("adjacent_with_different_embedded_parent", (primary, other, (0x1028, 0x1030, child[2])), (primary[:2], (0x1020, 0x1030)), 3),
    )
    witnesses, totals = [], Counter()
    for (name, rows, extents, indexed), base, enabled in product(cases, BASES, (False, True)):
        child_record = gap if gap in rows else child
        chain_records = ((child[2], chain_record(primary)), (grandchild[2], chain_record(child_record)))
        source, *_ = exception_image(b"\xc3" * 0x40, rows, unwind_records=chain_records)
        result = probe.discover(source, base, enabled)
        expected = (extents, 12 * indexed) if enabled else ((), 0)
        assert result == expected, (name, base, enabled, result, expected)
        totals.update(controls=1, declared_records=len(rows), indexed_records=result.indexed_table_bytes // 12,
                      observed_extents=len(result.extents))
        if enabled and base == BASES[0]:
            witnesses.append(dict(case=name, records=rows, unwind_info=[(rva, blob.hex()) for rva, blob in chain_records],
                                  extents=result.extents, indexed_records=indexed))
    return dict(totals), witnesses


def compare(image):
    probe = FunctionDiscoveryProbe(image)
    control_totals, witnesses = controls(probe)
    totals = Counter()

    def prepare_source(code, extents):
        rows, unwind = [], []
        for lo, hi in extents:
            begin, end = TEXT_RVA + lo, TEXT_RVA + hi
            if hi - lo == 1:
                rows.append((begin, end, XDATA_RVA))
                continue
            # Each multi-byte fixture ends with a one-byte RET.
            assert code[hi - 1] == 0xC3
            primary = (begin, end - 1, XDATA_RVA)
            rva = XDATA_RVA + 0x10 * (1 + len(unwind))
            rows.extend((primary, (end - 1, end, rva)))
            unwind.append((rva, chain_record(primary)))
        layout = exception_image(code, rows, unwind_records=unwind)
        expected = tuple((TEXT_RVA + lo, TEXT_RVA + hi) for lo, hi in extents)
        for base in BASES:
            observed = probe.discover(layout[0], base, True)
            assert observed == (expected, 12 * len(rows))
            totals.update(loaded_images=1, indexed_records=len(rows), aggregated_children=len(unwind))
        return layout, tuple((lo - TEXT_RVA, hi - TEXT_RVA) for lo, hi in observed.extents)

    pipeline = compare_decoded_module(image, prepare_source=prepare_source)
    return dict(controls=control_totals, witnesses=witnesses, discovery=dict(totals), pipeline=pipeline)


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
    result = dict(sha256=digest, ranges=observe(args.dll, image), components=["pe-function-discovery.json"],
                  fixtures=["synthetic version-one UNWIND_INFO and RUNTIME_FUNCTION rows",
                            "no unwind execution or dynamic exception registration",
                            "native aggregate extents supplied to the PE decoding and translation replay"],
                  comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
